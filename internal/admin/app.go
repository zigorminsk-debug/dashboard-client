// Package admin implements the administrator application: it monitors
// client servers and routers, receives agent reports, raises alerts and
// serves the HTML user interface.
package admin

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/devmon"
	"github.com/zigorminsk-debug/dashboard-client/internal/updater"
	"github.com/zigorminsk-debug/dashboard-client/internal/version"
	"github.com/zigorminsk-debug/dashboard-client/internal/vpn"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

// Options configure the application at start-up.
type Options struct {
	DataDir    string
	Background bool   // do not open the UI on start
	Dev        bool   // development mode: UI on 0.0.0.0 without token
	GUIAddr    string // override UI listen address
}

// HostStatus is the live state of a monitored host.
type HostStatus struct {
	State     string        `json:"state"` // unknown, up, down, paused, disabled
	Since     time.Time     `json:"since"`
	LastCheck time.Time     `json:"lastCheck"`
	LatencyMs float64       `json:"latencyMs"`
	Fails     int           `json:"fails"`
	LastError string        `json:"lastError,omitempty"`
	Via       string        `json:"via,omitempty"`      // direct | vpn
	ViaLabel  string        `json:"viaLabel,omitempty"` // "напрямую", "WireGuard (office)"
	Checks    []CheckResult `json:"checks,omitempty"`
	History   []Point       `json:"history"`
	Uptime    float64       `json:"uptime"`
	Checking  bool          `json:"checking"`
	// Dependent is the name of the parent host (router) that is down: the
	// alert of this host is merged into the parent's alert.
	Dependent string      `json:"dependent,omitempty"`
	SNMP      *SNMPStatus `json:"snmp,omitempty"`
	Router    *RouterInfo `json:"router,omitempty"`   // SSH: state and config backups
	Diag      string      `json:"diag,omitempty"`     // verdict of the diagnostics of the current outage
	Zabbix    *ZabbixInfo `json:"zabbix,omitempty"`   // Zabbix agent polling (zabbix.go)
	AgentFix  *AgentFix   `json:"agentFix,omitempty"` // «через агента»: agent to attach (agentfix.go)
	AgentAlt  *AgentAlt   `json:"agentAlt,omitempty"` // «через агента»: закреплённый агент не на связи, а другой агент этого клиента на связи (agentfix.go)
	HW        *HWInfo     `json:"hw,omitempty"`       // hardware polling (hardware.go)
	Dev       *DevInfo    `json:"dev,omitempty"`      // UPS / printer over SNMP (devices.go)
	zbxNext   time.Time
	zbxBusy   bool
	hwNext    time.Time
	hwBusy    bool
	hwForce   bool // «Опросить сейчас» нажали во время опроса: повторить сразу после него
	next      time.Time
	snmpNext  time.Time
	snmpBusy  bool
	postponed int
	lastProbe time.Time // agent hosts: time of the last applied agent result
	agentNext time.Time // agent hosts: next check that the agent still reports
}

// Point is one history sample.
type Point struct {
	T  int64   `json:"t"`
	OK bool    `json:"ok"`
	Ms float64 `json:"ms"`
}

// UpdateInfo describes the result of the last update check.
type UpdateInfo struct {
	Current    string    `json:"current"`
	Latest     string    `json:"latest,omitempty"`
	Available  bool      `json:"available"`
	Notes      string    `json:"notes,omitempty"`
	URL        string    `json:"url,omitempty"`
	CheckedAt  time.Time `json:"checkedAt"`
	Error      string    `json:"error,omitempty"`
	Installing bool      `json:"installing"`
	notified   string
}

// App is the administrator application.
type App struct {
	opt  Options
	dir  string
	mu   sync.RWMutex
	data *dataFile
	// push: порт телефона, код подключения, ключ VAPID (push.go, 1.0.267)
	push pushState
	// syslogAddr is non-empty only after the UDP listener successfully binds.
	syslogAddr string
	syslogTCPAddr string
	syslogTLSAddr string
	syslogRate map[string]syslogRateWindow
	// secLogWrites / secLogWriteMu: background writes of seclogs/*.json
	secLogWrites  sync.WaitGroup
	secLogWriteMu sync.Mutex
	// netLogs: received Syslog by client ID (networklogs.json, not data.json)
	netLogs      map[string][]NetworkLog
	netLogsDirty bool
	// syslogConns limits simultaneous TCP/TLS Syslog connections
	syslogConns chan struct{}
	// syslogGlobal: a rate limit over all sources, checked before a.mu
	syslogGlobalMu sync.Mutex
	syslogGlobal   syslogRateWindow
	// relMirror: зеркало релиза для агентов (mirror.go, 1.0.297)
	relMirror *releaseMirror
	// consoleSeen: IDs of the local console events already in the journal
	// (an event is sent again when the reply to its report was lost)
	consoleSeen map[string]time.Time
	// callSeen: nonce of the «позвать администратора» заявки already in the
	// journal (the report can be delivered again), callShots: their
	// screenshots (calls.go, kept until закрытия заявки or 7 days).
	callSeen  map[string]time.Time
	callShots map[string][]byte
	// extScans: результаты проверки внешних портов клиентов (portscan.go,
	// 1.0.50) — по ID клиента; extTick: когда в последний раз автопроверка
	// брала клиента (раз в час, раз в неделю по клиенту).
	extScans  map[string]*ExtScanResult
	mailScans map[string]*MailScanResult // почта и репутация (mailscan.go, 1.0.75)
	mailTick  time.Time
	extTick   time.Time

	status   map[string]*HostStatus // by host ID
	alerts   []*Alert
	events   []LogEvent
	agents   map[string]*AgentRec
	update   UpdateInfo
	soundOff bool     // temporary mute from the tray
	ai         []*AIReq   // очередь AI-канала (aipanel.go): ждёт отправки в Chrome
	aiExtSeen  time.Time  // расширение опрашивало очередь (pending/ping) — extSeen в state
	psDiag     map[string]string // cmdID → ключ avthreat: ждём разбор угрозы (avdiag)
	wpi        map[string]*wpiCache // clientID → последний список папки WPI (wpi.go, 1.0.172)
	// grace/graceUntil: пауза сигналов и уведомлений после обновления
	// программы (grace.go, 1.0.66) — до связи с агентами снимка, ≤ 5 минут.
	grace      *updateGrace
	graceUntil time.Time

	// TOTP (totp.go): разблокировка опасных функций — до недавнего верного
	// кода Google Authenticator. Секрет живёт в Settings.TotpSecret.
	totpUntil   time.Time
	totpLock    time.Time
	totpFails   int
	totpPending string // подготовленный секрет до подтверждения кодом

	// Подтверждение опасных действий на телефоне (phoneapprove.go, 1.0.274):
	// запросы, ждущие «Разрешить» / «Запретить», и адреса, с которых
	// открывали панель по ссылке с токеном (пуш о входе с нового адреса).
	approvals map[string]*approval
	guiSeen   map[string]time.Time

	// Геолокация внешних адресов схемы (geo.go): кэш ip → страна.
	geoMu   sync.Mutex
	geoCache map[string]geoEntry

	// Новости об угрозах и каталог CISA KEV (threatfeed.go, 1.0.306).
	tf threatFeeds

	// Репутация внешних адресов (rept.go): кэш ip → упоминания в угрозах.
	repMu    sync.Mutex
	repCache map[string]repEntry

	tray       *winapi.Tray
	lastSound  time.Time
	saveCh     chan struct{}
	agentSave  chan struct{}
	lan        map[string]*LanState       // client ID -> devices found by agents
	ng         map[string]*ngState        // client ID -> контроль локальной сети (netguard.go)
	ngDirty    bool                       // netguard.json нужно записать
	rejected   map[string]*rejectedReport // rejected agent reports (rejected.go)
	rejLogHour time.Time                  // events about rejected reports this hour
	rejLogN    int
	routers    map[string]*RouterState // host ID -> SSH state, config versions
	routerWake chan struct{}
	quit       chan struct{}
	quitOnce   sync.Once
	agentSrv   *http.Server
	guiURL     string
	certFP     string
	sem        chan struct{}
	wakeCh     chan struct{}

	incidents   []*Incident
	resumable   map[string]*Incident // incidents open at the last shutdown (see loadIncidents)
	resumeUntil time.Time
	incSave     chan struct{}
	tgMsgs      map[string]string // telegram chat:message -> incident ID
	tgOrder     []string
	onCallID    string // the on-call staff ID at the last tick (oncall.go)
	onCallInit  bool
	lastDaily   string
	expiry      map[string]ExpiryStatus
	expiryWake  chan struct{}
	deadlineAt  time.Time // last run of deadlineAlertsLocked
	history     *History
	commands    []*PendingCommand
	installs    map[string]*installJob // remote agent installations (install.go)
	// autoTries: попытки автоустановки на новые устройства сети — по
	// ключу «client|device», только в памяти (autoinstall.go);
	// autoWarned: последняя причина «включена, но работать не будет» —
	// в журнал один раз, а не с каждым отчётом.
	autoTries  map[string]*autoTry
	autoWarned string

	// helpSessions: active remote support sessions «help me please»
	// (help.go, 1.0.67), keyed by agent ID. Each holds the control messages
	// the agent picks up in Reply.Help (inputs, terminal, chat), the latest
	// screen frame, the chat log and the audit trail. Consent is the user's
	// active «позвать администратора» call.
	helpSessions map[string]*helpSession
	helpAccess   map[string]*helpAccessReq // consent requests (help.go, 1.0.73)

	exeHashes exeHashCache // official SHA-256 of agent files per version (exehash.go)

	lastBackup    time.Time
	lastBackupErr string
	backupBusy    bool

	// самодиагностика панели (selfcheck.go, 1.0.262): ошибки записи
	// data.json — счётчик и время последней, строка ежедневной сводки
	saveErrs    int
	lastSaveErr time.Time
	// подмена места на диске в тестах (selfcheck_test.go)
	dataFreeOverride uint64
	dataFreeKnown    bool

	netMu      sync.Mutex
	netOK      bool
	netChecked time.Time

	lastTick  time.Time // monitorLoop liveness (watchdog)
	heartbeat HeartbeatInfo

	rc      *remoteConn // workstation mode: connection to the main server
	rcState remoteState
	// curRC is the standby server used while the main one is down
	// (standby.go); nil = a.rc.
	curRC      atomic.Pointer[remoteConn]
	rcFailures int // consecutive failed polls of the current server (remoteLoop)

	fo       *foWorkstation // workstation: replication, election, standby role (standby.go)
	foSrv    *foServer      // server: workstations able to take over (failover.go)
	standby  *standbyInfo   // set in the copy of the program that works as a standby server
	headless bool           // no tray, sound or UI of its own (the standby copy)

	diags     map[string]*Diag // host ID -> last diagnostics (diag.go)
	diagNetFn *diagRunner      // tests: fake network
}

// HeartbeatInfo is the state of the external heartbeat (dead man's switch).
type HeartbeatInfo struct {
	Last  time.Time `json:"last,omitempty"`
	Error string    `json:"error,omitempty"`
}

// DataDir returns the default data directory (%APPDATA%\Zentrix CSL).
func DataDir() string {
	base, err := os.UserConfigDir()
	if err != nil {
		base = "."
	}
	return filepath.Join(base, "NetMonitor")
}

// needTotpAfterUpdate: обновление без ключа Google Authenticator —
// настройка обязательна. Первый запуск (пустой oldVer) не считается.
func needTotpAfterUpdate(oldVer, newVer, secret string) bool {
	return oldVer != "" && oldVer != newVer && secret == ""
}

// New creates the application and loads its data.
func New(opt Options) (*App, error) {
	dir := opt.DataDir
	if dir == "" {
		dir = DataDir()
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	setupLog(filepath.Join(dir, "netmonitor.log"))
	d, err := loadData(dir)
	if err != nil {
		return nil, err
	}
	a := newAppStruct(opt, dir, d)
	a.events = loadEvents(dir, 3000)
	a.loadAgents()
	a.loadLan()
	a.loadNetGuard()
	a.loadNetLogs() // Syslog of network devices (network_compliance.go)
	a.loadRouters()
	a.loadIncidents()
	a.loadFailover()
	a.loadUpdateGrace() // пауза сигналов после обновления (grace.go, 1.0.66)
	a.history = loadHistory(a.historyPath())
	if s := d.Settings; s.Role == "client" && s.RemoteServer != "" && s.RemoteToken != "" {
		if u, err := url.Parse(s.RemoteServer); err == nil && u.Host != "" {
			a.rc = newRemoteConn(&connInfo{base: &url.URL{Scheme: u.Scheme, Host: u.Host}, token: s.RemoteToken, fp: s.RemoteFP})
			a.rcState.Error = "подключение…"
		}
	}
	// (1.0.67) обновление, поставленное вручную (Setup-установщиком) или
	// версией раньше 1.0.66 (без снимка update-grace.json): при первом запуске
	// новой версии — та же пауза сигналов, что делает снимок (grace.go).
	a.startupGrace()
	// Обязательная настройка Google Authenticator после обновления: версия
	// сменилась, ключа нет — панель не откроется до ввода кода (1.0.149).
	// Рабочее место живёт данными сервера (a.rc != nil), dev-сборки не
	// блокируем — ставит флаг только сервер.
	if a.rc == nil && !updater.IsDev() &&
		needTotpAfterUpdate(a.data.Settings.LastVersion, version.Version, a.data.Settings.TotpSecret) {
		a.data.Settings.NeedTotp = true
	}
	a.data.Settings.LastVersion = version.Version
	saveData(dir, d) // persist generated keys/tokens
	return a, nil
}

// newAppStruct creates the application object without loading anything
// (New; the standby server copy in standby.go).
func newAppStruct(opt Options, dir string, d *dataFile) *App {
	return &App{
		opt: opt, dir: dir, data: d,
		status:     map[string]*HostStatus{},
		agents:     map[string]*AgentRec{},
		saveCh:     make(chan struct{}, 1),
		agentSave:  make(chan struct{}, 1),
		lan:        map[string]*LanState{},
		routers:    map[string]*RouterState{},
		routerWake: make(chan struct{}, 1),
		quit:       make(chan struct{}),
		sem:        make(chan struct{}, 48),
		wakeCh:     make(chan struct{}, 1),
		update:     UpdateInfo{Current: version.Version},

		incSave:    make(chan struct{}, 1),
		expiry:     map[string]ExpiryStatus{},
		expiryWake: make(chan struct{}, 1),
		extScans:   d.ExtPorts,
		netOK:      true,
	}
}

func setupLog(path string) {
	if st, err := os.Stat(path); err == nil && st.Size() > 2*1024*1024 {
		os.Remove(path + ".1")
		os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	if winapi.Supported && !winapi.HasConsole() {
		log.SetOutput(f)
	} else {
		log.SetOutput(io.MultiWriter(os.Stderr, f))
	}
	log.SetFlags(log.LstdFlags)
}

// Settings returns a copy of the settings.
func (a *App) Settings() Settings {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.data.Settings
}

// GUIURL returns the address of the web interface including the token.
func (a *App) GUIURL() string { return a.guiURL }

func (a *App) requestSave() {
	select {
	case a.saveCh <- struct{}{}:
	default:
	}
}

func (a *App) saver() {
	for {
		select {
		case <-a.saveCh:
			a.mu.Lock()
			a.absorbLegacyNetLogsLocked() // Syslog never goes into data.json
			a.mu.Unlock()
			a.mu.RLock()
			err := saveData(a.dir, a.data)
			a.mu.RUnlock()
			if err != nil {
				log.Printf("save: %v", err)
				a.mu.Lock()
				a.saveErrs++
				a.lastSaveErr = time.Now()
				a.mu.Unlock()
			}
		case <-a.agentSave:
			a.saveAgents()
		case <-a.incSave:
			a.saveIncidents()
		case <-a.quit:
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// Run starts all services and blocks until Quit is called.
func (a *App) Run() error {
	updater.CleanupOld()
	log.Printf("Zentrix CSL %s запущен, данные: %s", version.Version, a.dir)
	if err := a.startGUI(); err != nil {
		return err
	}
	if a.clientMode() {
		// workstation: monitoring is done by the server, this copy shows its
		// data and raises notifications
		log.Printf("Режим рабочего места, сервер: %s", a.rc.info.base.Host)
		go a.saver()
		go a.updateLoop()
		go a.remoteLoop()
		a.startFailoverWorkstation()
		a.restartPushRelay() // точка подключения телефонов в офисе рабочего места (push_relay.go)
		a.applyAutostart()
		a.setupTray()
		if !a.opt.Background {
			go func() { time.Sleep(400 * time.Millisecond); a.OpenUI() }()
		}
		<-a.quit
		a.stopFailoverWorkstation()
		a.mu.RLock()
		saveData(a.dir, a.data)
		a.mu.RUnlock()
		if a.tray != nil {
			a.tray.Remove()
		}
		log.Printf("Zentrix CSL остановлен")
		return nil
	}
	a.checkDowntime(time.Now())
	a.restartAgentServer()
	a.startMikroTikSyslog() // optional UDP listener, enabled only by ZENTRIX_SYSLOG_ADDR
	a.restartPushServer() // порт телефона для пуш-уведомлений (push.go), если включён
	go a.saver()
	go a.monitorLoop()
	go a.alertLoop()
	go a.updateLoop()
	go a.telegramLoop()
	go a.expiryLoop()
	go a.minuteLoop()
	go a.heartbeatLoop()
	go a.routerLoop()
	a.applyAutostart()
	a.setupTray()
	if !a.opt.Background {
		go func() { time.Sleep(400 * time.Millisecond); a.OpenUI() }()
	}
	<-a.quit
	a.mu.RLock()
	saveData(a.dir, a.data)
	a.mu.RUnlock()
	a.saveAgents()
	a.saveIncidents()
	a.secLogWrites.Wait() // the last journal snapshots reach the disk
	a.history.Save(a.historyPath())
	a.writeAlive(true)
	if a.tray != nil {
		a.tray.Remove()
	}
	log.Printf("Zentrix CSL остановлен")
	return nil
}

// Quit stops the application.
func (a *App) Quit() {
	a.quitOnce.Do(func() { close(a.quit) })
}

// OpenUI shows the web interface: a chromeless Edge/Chrome "app" window or
// the default browser.
func (a *App) OpenUI() {
	url := a.guiURL
	s := a.Settings()
	if s.OpenInAppWindow && winapi.Supported {
		profile := filepath.Join(a.dir, "ui-profile")
		for _, exe := range browserCandidates() {
			if _, err := os.Stat(exe); err == nil {
				cmd := exec.Command(exe, "--app="+url, "--user-data-dir="+profile, "--window-size=1360,860", "--no-first-run", "--no-default-browser-check")
				if err := cmd.Start(); err == nil {
					start := time.Now()
					go func() {
						// окно не появилось (занят профиль, политика, антивирус) —
						// не молчим: открываем обычным браузером
						if err := cmd.Wait(); err == nil || time.Since(start) > 3*time.Second {
							return
						}
						log.Printf("app-окно не открылось: %v — пробую обычный браузер", err)
						if e := winapi.OpenURL(url); e != nil {
							a.openUIError(url, e)
						}
					}()
					return
				}
			}
		}
	}
	if err := winapi.OpenURL(url); err != nil {
		a.openUIError(url, err)
	}
}

// openUIError: ShellExecute не сработал — последняя попытка rundll32, а если
// и она нет — сообщение в трее: «нажатие ничего не показывает» не должно
// оставаться без объяснения.
func (a *App) openUIError(url string, err error) {
	log.Printf("open UI: %v", err)
	if e := exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start(); e == nil {
		return
	}
	if a.tray != nil {
		a.tray.Notify("Не удалось открыть панель", trimRunes(err.Error(), 200), winapi.NotifyError)
	}
}

func browserCandidates() []string {
	var out []string
	for _, env := range []string{"ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"} {
		base := os.Getenv(env)
		if base == "" {
			continue
		}
		out = append(out,
			filepath.Join(base, `Microsoft\Edge\Application\msedge.exe`),
			filepath.Join(base, `Google\Chrome\Application\chrome.exe`))
	}
	return out
}

// ---------------------------------------------------------------- autostart

const runKey = `Software\Microsoft\Windows\CurrentVersion\Run`

func (a *App) applyAutostart() {
	if !winapi.Supported || a.opt.Dev {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	if a.Settings().AutoStart {
		if err := winapi.RegSetString(winapi.HKEY_CURRENT_USER, runKey, "Zentrix CSL", `"`+exe+`" --background`); err != nil {
			log.Printf("autostart: %v", err)
		}
		// 1.0.193: значение автозапуска переименовано — убрать прежнее «NetMonitor»,
		// чтобы панель не стартовала дважды
		winapi.RegDeleteValue(winapi.HKEY_CURRENT_USER, runKey, "NetMonitor")
	} else {
		winapi.RegDeleteValue(winapi.HKEY_CURRENT_USER, runKey, "Zentrix CSL")
		winapi.RegDeleteValue(winapi.HKEY_CURRENT_USER, runKey, "NetMonitor")
	}
}

// ---------------------------------------------------------------- monitoring

func (a *App) wake() {
	select {
	case a.routerWake <- struct{}{}:
	default:
	}
	select {
	case a.wakeCh <- struct{}{}:
	default:
	}
}

func (a *App) monitorLoop() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	first := true
	for {
		select {
		case <-a.quit:
			return
		case <-t.C:
		case <-a.wakeCh:
		}
		now := time.Now()
		type job struct {
			c *Client
			h Host
		}
		var jobs, snmpJobs, zbxJobs, hwJobs []job
		a.mu.Lock()
		a.lastTick = now
		a.helpPruneLocked(now) // drop ended remote support sessions (help.go)
		s := a.data.Settings
		seen := map[string]bool{}
		i := 0
		for _, c := range a.data.Clients {
			paused := c.IsPaused(now)
			for _, h := range c.Hosts {
				seen[h.ID] = true
				st := a.status[h.ID]
				if st == nil {
					st = &HostStatus{State: "unknown", Since: now}
					a.status[h.ID] = st
				}
				if paused || !h.Enabled {
					newState := "paused"
					if !h.Enabled {
						newState = "disabled"
					}
					if st.State != newState {
						st.State, st.Since, st.Fails = newState, now, 0
						a.resolveLocked("host:"+h.ID, "", true)
					}
					continue
				}
				if st.State == "paused" || st.State == "disabled" {
					st.State, st.Since = "unknown", now
				}
				if h.Conn == "agent" {
					// checked by the client's agent: results arrive with its reports
					a.agentHostTickLocked(c, h, st, now, s)
					continue
				}
				if h.Zabbix && !st.zbxBusy && !now.Before(st.zbxNext) {
					st.zbxBusy = true
					zbxJobs = append(zbxJobs, job{c, *h})
				}
				if h.HW && !st.hwBusy && !now.Before(st.hwNext) {
					st.hwBusy = true
					hwJobs = append(hwJobs, job{c, *h})
				}
				if h.SNMP && h.Conn != "agent" && !st.snmpBusy && !now.Before(st.snmpNext) {
					st.snmpBusy = true
					snmpJobs = append(snmpJobs, job{c, *h})
				} else if !h.SNMP && st.SNMP != nil {
					st.SNMP = nil
					a.resolvePrefixLocked("anom:snmp:"+h.ID+":", nil)
				}
				if devKind(h) == "" && st.Dev != nil {
					st.Dev = nil
					a.resolvePrefixLocked("dev:"+h.ID+":", nil)
				}
				if st.Checking || now.Before(st.next) {
					continue
				}
				if first {
					// spread the initial checks over a few seconds
					st.next = now.Add(time.Duration(i%10) * 300 * time.Millisecond)
					i++
					if st.next.After(now) {
						continue
					}
				}
				st.Checking = true
				jobs = append(jobs, job{c, *h})
			}
		}
		a.dropZabbixRecsLocked()
		a.dropHWRecsLocked()
		for id := range a.status {
			if !seen[id] {
				delete(a.status, id)
				a.resolveLocked("host:"+id, "", true)
				a.resolvePrefixLocked("anom:snmp:"+id+":", nil)
			}
		}
		a.mu.Unlock()
		first = false
		for _, j := range jobs {
			go a.runCheck(j.c, j.h, s)
		}
		for _, j := range snmpJobs {
			if devKind(&j.h) != "" {
				go a.runDevSNMP(j.c, j.h)
			} else {
				go a.runSNMP(j.c, j.h, s)
			}
		}
		for _, j := range zbxJobs {
			go a.runZabbix(j.c, j.h, s)
		}
		for _, j := range hwJobs {
			go a.runHW(j.c, j.h)
		}
	}
}

// CheckNow schedules an immediate check of a host (or all hosts of a client).
func (a *App) CheckNow(id string) {
	a.mu.Lock()
	for _, c := range a.data.Clients {
		for _, h := range c.Hosts {
			if h.ID == id || c.ID == id || id == "" {
				if st := a.status[h.ID]; st != nil {
					st.next = time.Time{}
				}
			}
		}
	}
	a.mu.Unlock()
	a.wake()
}

func (a *App) runCheck(c *Client, h Host, s Settings) {
	a.sem <- struct{}{}
	defer func() { <-a.sem }()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	res := checkHost(ctx, &h, s.DefaultTimeout)
	cancel()
	// a failed check of a public address: make sure the administrator's own
	// internet connection works before blaming the client
	netOK, netProbed := true, false
	if !res.ok && res.vpnDown == nil && h.Conn != "vpn" && !isPrivateHost(h.Address) {
		netOK, netProbed = a.internetOK(), true
	}
	now := time.Now()

	a.mu.Lock()
	defer a.mu.Unlock()
	a.applyCheckLocked(c, h, res, s, now, netOK, netProbed)
}

// applyCheckLocked updates the host status with a check result: history,
// failure threshold, dependencies and alerts. It is used for the checks of
// this computer and for the results reported by agents (local network).
func (a *App) applyCheckLocked(c *Client, h Host, res checkResult, s Settings, now time.Time, netOK, netProbed bool) {
	interval := h.Interval
	if interval <= 0 {
		interval = s.DefaultInterval
	}
	threshold := h.FailThreshold
	if threshold <= 0 {
		threshold = s.FailThreshold
	}
	st := a.status[h.ID]
	if st == nil {
		return
	}
	st.Checking = false
	st.LastCheck = now
	st.Checks = res.checks
	a.tlsCertAlertLocked(c, h, res.checks, now)
	st.next = now.Add(time.Duration(interval) * time.Second)
	if d := res.vpnDown; d != nil {
		// Local problem: do not blame the client; one alert per VPN.
		st.LastError = res.err
		st.Via, st.ViaLabel = "vpn", d.Label()
		if st.State != "down" {
			st.State = "unknown"
		}
		a.raiseLocked(alertSpec{Key: vpnAlertKey(&h), Severity: "critical", Title: d.Label() + " не подключён",
			Message: "Узлы, которые проверяются через " + d.Label() + ", проверить невозможно — тревоги по ним не создаются. " +
				"Подключите VPN на этом компьютере (адаптер должен быть включён и получить IP-адрес)."})
		st.next = now.Add(15 * time.Second)
		return
	}
	if !netOK {
		st.LastError = "нет интернета на компьютере администратора"
		if st.State != "down" {
			st.State = "unknown"
		}
		a.raiseLocked(alertSpec{Key: "local:internet", Severity: "critical", Title: "Нет интернета на компьютере Zentrix CSL",
			Message: "Внешние адреса недоступны, проверки клиентов приостановлены — тревоги по клиентам не создаются, пока связь не восстановится."})
		st.next = now.Add(15 * time.Second)
		return
	}
	if netProbed || (res.ok && res.via == "direct" && !isPrivateHost(h.Address)) {
		a.resolveLocked("local:internet", "Интернет на компьютере Zentrix CSL восстановлен", false)
	}
	if h.Conn == "vpn" || res.via == "vpn" {
		a.resolveLocked(vpnAlertKey(&h), vpn.Title(h.VPN)+" снова подключён", false)
	}
	st.History = append(st.History, Point{T: now.Unix(), OK: res.ok, Ms: res.ms})
	if len(st.History) > 180 {
		st.History = st.History[len(st.History)-180:]
	}
	okN := 0
	for _, p := range st.History {
		if p.OK {
			okN++
		}
	}
	st.Uptime = float64(okN) * 100 / float64(len(st.History))
	up := 0.0
	if res.ok {
		up = 1
		a.history.Add("host:"+h.ID+":ms", now, res.ms)
	}
	a.history.Add("host:"+h.ID+":up", now, up)
	clientName := c.Name
	if res.ok {
		st.LatencyMs, st.Via, st.ViaLabel, st.LastError, st.Fails, st.postponed, st.Diag = res.ms, res.via, res.label, "", 0, 0, ""
		if st.State != "up" {
			wasDown := st.State == "down"
			st.State, st.Since = "up", now
			dep := st.Dependent
			st.Dependent = ""
			if wasDown {
				msg := fmt.Sprintf("%s / %s снова доступен (%s)", clientName, h.Name, res.label)
				if dep != "" {
					a.resolveLocked("host:"+h.ID, "", true)
				} else {
					a.resolveLocked("host:"+h.ID, msg, false)
				}
				a.childrenRecoveredLocked(c, h.ID, now)
			}
			if h.ParentID != "" {
				a.refreshParentAlertLocked(c, h.ParentID)
			}
		}
		return
	}
	st.Fails++
	st.LastError = res.err
	st.Via, st.ViaLabel = res.via, res.label
	if st.Fails < threshold {
		// confirm the failure quickly instead of waiting a full interval
		retry := 10 * time.Second
		if time.Duration(interval)*time.Second < retry {
			retry = time.Duration(interval) * time.Second
		}
		st.next = now.Add(retry)
		return
	}
	// dependency: if the parent (router) is failing too, wait for its
	// verdict instead of raising a separate alert for every device behind it
	if parent, pst := a.parentStatusLocked(c, h.ParentID); parent != nil {
		if pst.State == "down" {
			if st.State != "down" {
				st.State, st.Since = "down", now
			}
			st.Dependent = parent.Name
			a.resolveLocked("host:"+h.ID, "", true)
			a.refreshParentAlertLocked(c, parent.ID)
			return
		}
		if (pst.Fails > 0 || pst.Checking) && st.postponed < 6 {
			st.postponed++
			pst.next = time.Time{}
			st.next = now.Add(5 * time.Second)
			a.wake()
			return
		}
	}
	if st.State != "down" {
		st.State, st.Since = "down", now
	}
	st.Dependent = ""
	a.raiseLocked(alertSpec{Key: "host:" + h.ID, ClientID: c.ID, HostID: h.ID, Severity: "critical",
		Title:   fmt.Sprintf("%s: %s не отвечает", clientName, h.Name),
		Message: kindName(h.Kind) + ": " + res.err})
	if !c.IsPaused(now) {
		a.startDiagLocked(c, h, true, false) // why is it down? (once per outage)
	}
	a.mergeChildrenLocked(c, h.ID, now)
	a.refreshParentAlertLocked(c, h.ID)
}

// parentStatusLocked returns the nearest parent host and its status.
func (a *App) parentStatusLocked(c *Client, parentID string) (*Host, *HostStatus) {
	seen := map[string]bool{}
	for parentID != "" && !seen[parentID] {
		seen[parentID] = true
		var p *Host
		for _, h := range c.Hosts {
			if h.ID == parentID {
				p = h
			}
		}
		if p == nil {
			return nil, nil
		}
		st := a.status[p.ID]
		if st == nil || st.State == "paused" || st.State == "disabled" {
			parentID = p.ParentID // skip disabled parents
			continue
		}
		return p, st
	}
	return nil, nil
}

// descendantsLocked returns all hosts depending (directly or indirectly) on id.
func descendants(c *Client, id string) []*Host {
	var out []*Host
	seen := map[string]bool{id: true}
	queue := []string{id}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, h := range c.Hosts {
			if h.ParentID == cur && !seen[h.ID] {
				seen[h.ID] = true
				out = append(out, h)
				queue = append(queue, h.ID)
			}
		}
	}
	return out
}

// mergeChildrenLocked closes the alerts of hosts behind a failed parent.
func (a *App) mergeChildrenLocked(c *Client, parentID string, now time.Time) {
	var parent *Host
	for _, h := range c.Hosts {
		if h.ID == parentID {
			parent = h
		}
	}
	if parent == nil {
		return
	}
	for _, ch := range descendants(c, parentID) {
		st := a.status[ch.ID]
		if st == nil || st.State != "down" {
			continue
		}
		st.Dependent = parent.Name
		a.resolveLocked("host:"+ch.ID, "", true)
	}
}

// childrenRecoveredLocked re-checks hosts behind a recovered parent at once.
func (a *App) childrenRecoveredLocked(c *Client, parentID string, now time.Time) {
	for _, ch := range descendants(c, parentID) {
		if st := a.status[ch.ID]; st != nil && st.Dependent != "" {
			st.Dependent = ""
			st.next = time.Time{}
			st.postponed = 0
		}
	}
	a.wake()
}

// refreshParentAlertLocked updates the combined "office is down" alert.
func (a *App) refreshParentAlertLocked(c *Client, parentID string) {
	var parent *Host
	for _, h := range c.Hosts {
		if h.ID == parentID {
			parent = h
		}
	}
	if parent == nil {
		return
	}
	var al *Alert
	for _, x := range a.alerts {
		if x.Active && x.Key == "host:"+parentID {
			al = x
		}
	}
	if al == nil {
		return
	}
	var names []string
	for _, ch := range descendants(c, parentID) {
		if st := a.status[ch.ID]; st != nil && st.State == "down" && st.Dependent != "" {
			names = append(names, ch.Name)
		}
	}
	st := a.status[parentID]
	base := kindName(parent.Kind) + ": "
	if st != nil {
		base += st.LastError
	}
	title := fmt.Sprintf("%s: %s не отвечает", c.Name, parent.Name)
	msg := base
	if len(names) > 0 {
		title = fmt.Sprintf("%s: офис недоступен (%s не отвечает)", c.Name, parent.Name)
		msg += ". Также недоступны: " + strings.Join(names, ", ")
	}
	al.Title, al.Message = title, msg
	if in := a.findIncident(al.IncidentID); in != nil {
		in.Title, in.Message = title, msg
	}
}

// isPrivateHost reports whether the address is a LAN/VPN address that does
// not depend on the internet connection.
func isPrivateHost(addr string) bool {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		addr = h
	}
	ip := net.ParseIP(strings.TrimSpace(addr))
	if ip == nil {
		return false
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return true
	}
	// Radmin VPN 26.0.0.0/8, CGNAT 100.64.0.0/10 (Tailscale)
	if v4 := ip.To4(); v4 != nil && (v4[0] == 26 || (v4[0] == 100 && v4[1]&0xc0 == 64)) {
		return true
	}
	return false
}

var netProbeTargets = []string{"1.1.1.1:443", "8.8.8.8:443", "77.88.8.8:443", "9.9.9.9:443"}

// internetOK checks the administrator's internet connection (cached 20 s).
func (a *App) internetOK() bool {
	a.netMu.Lock()
	defer a.netMu.Unlock()
	if time.Since(a.netChecked) < 20*time.Second {
		return a.netOK
	}
	ok := make(chan bool, len(netProbeTargets))
	for _, t := range netProbeTargets {
		go func(t string) {
			c, err := net.DialTimeout("tcp", t, 3*time.Second)
			if err == nil {
				c.Close()
			}
			ok <- err == nil
		}(t)
	}
	res := false
	for range netProbeTargets {
		if <-ok {
			res = true
		}
	}
	a.netOK, a.netChecked = res, time.Now()
	return res
}

// runSNMP polls a router via SNMP.
func (a *App) runSNMP(c *Client, h Host, s Settings) {
	a.mu.RLock()
	var prev *SNMPStatus
	if st := a.status[h.ID]; st != nil {
		prev = st.SNMP
	}
	a.mu.RUnlock()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	res := pollSNMP(ctx, &h, prev)
	cancel()
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	st := a.status[h.ID]
	if st == nil {
		return
	}
	st.snmpBusy = false
	every := time.Duration(h.Interval) * time.Second
	if every < 60*time.Second {
		every = 60 * time.Second
	}
	st.snmpNext = now.Add(every)
	cl := a.findClient(c.ID)
	if cl == nil {
		return
	}
	if res.Error != "" {
		if prev != nil {
			res.Ifs, res.SysName, res.SysDescr, res.UptimeSec = prev.Ifs, prev.SysName, prev.SysDescr, prev.UptimeSec
			res.CPUPercent, res.MemTotalBytes, res.MemUsedBytes, res.Storage, res.TemperatureC = prev.CPUPercent, prev.MemTotalBytes, prev.MemUsedBytes, prev.Storage, prev.TemperatureC
		}
		st.SNMP = res
		return
	}
	// reboot detection: uptime went back
	if prev != nil && prev.Error == "" && prev.UptimeSec > 0 && res.UptimeSec+60 < prev.UptimeSec+int64(now.Sub(prev.At).Seconds()) && res.UptimeSec < prev.UptimeSec {
		res.Reboots++
		a.raiseLocked(alertSpec{Key: "snmp:" + h.ID + ":reboot:" + strconv.FormatInt(now.Unix(), 10), ClientID: c.ID, HostID: h.ID, Severity: "warning",
			Title:   fmt.Sprintf("%s: %s перезагрузился", cl.Name, h.Name),
			Message: fmt.Sprintf("Время работы сброшено: %s (было %s). Возможно, пропадало питание.", humanDuration(time.Duration(res.UptimeSec)*time.Second), humanDuration(time.Duration(prev.UptimeSec)*time.Second)),
			OneShot: true})
	}
	keep := map[string]bool{}
	cpuLimit := s.CPUWarnPct
	if cpuLimit <= 0 { cpuLimit = 85 }
	if res.CPUPercent > 0 && float64(res.CPUPercent) >= cpuLimit {
		k := "snmp:" + h.ID + ":cpu"
		keep[k] = true
		a.raiseLocked(alertSpec{Key:k, ClientID:c.ID, HostID:h.ID, Severity:"warning", Title:fmt.Sprintf("%s: %s — высокая загрузка CPU (%d%%)", c.Name, h.Name, res.CPUPercent), Message:"SNMP сообщает о высокой загрузке процессора устройства."})
	}
	memLimit := s.MemWarnPct
	if memLimit <= 0 { memLimit = 90 }
	if res.MemTotalBytes > 0 && float64(res.MemUsedBytes)*100/float64(res.MemTotalBytes) >= memLimit {
		k := "snmp:" + h.ID + ":memory"
		keep[k] = true
		pct := int(float64(res.MemUsedBytes)*100/float64(res.MemTotalBytes)+0.5)
		a.raiseLocked(alertSpec{Key:k, ClientID:c.ID, HostID:h.ID, Severity:"warning", Title:fmt.Sprintf("%s: %s — память занята на %d%%", c.Name, h.Name, pct), Message:"SNMP сообщает о высокой утилизации памяти."})
	}
	if res.TemperatureC >= 75 {
		k := "snmp:" + h.ID + ":temperature"
		keep[k] = true
		a.raiseLocked(alertSpec{Key:k, ClientID:c.ID, HostID:h.ID, Severity:"warning", Title:fmt.Sprintf("%s: %s — температура %.1f °C", c.Name, h.Name, res.TemperatureC), Message:"Температура получена из настроенного SNMP OID; проверьте порог производителя."})
	}
	for _, disk := range res.Storage {
		// only disks, flash and network volumes: virtual memory, swap and
		// caches of a Linux NAS are «full» all the time; the key is the
		// partition name, not its position (devices list rows in any order)
		kind := disk.Kind
		if kind == "" {
			kind = devmon.StorageKind(disk.Type, disk.Description)
		}
		if kind == devmon.StorageDisk && disk.UsedPct >= 90 {
			k := "snmp:" + h.ID + ":storage:" + devmon.StorageAlertKey(disk.Description)
			keep[k] = true
			a.raiseLocked(alertSpec{Key:k, ClientID:c.ID, HostID:h.ID, Severity:"warning", Title:fmt.Sprintf("%s: %s — хранилище %s заполнено на %.0f%%", c.Name, h.Name, disk.Description, disk.UsedPct), Message:"Свободное место на разделе или накопителе заканчивается."})
		}
	}
	recorded := 0
	for _, ifc := range res.Ifs {
		label := ifc.Name
		if ifc.Alias != "" {
			label += " (" + ifc.Alias + ")"
		}
		if ifc.Watched {
			k := "snmp:" + h.ID + ":if:" + strings.ToLower(ifc.Name)
			if !ifc.Up {
				keep[k] = true
				a.raiseLocked(alertSpec{Key: k, ClientID: c.ID, HostID: h.ID, Severity: "warning",
					Title:   fmt.Sprintf("%s: канал %s не работает", cl.Name, label),
					Message: "Интерфейс " + label + " на " + h.Name + " отключён (link down). Если это резервный провайдер — офис работает без резерва."})
			}
		}
		if (ifc.Watched || (ifc.Up && ifc.InBps+ifc.OutBps > 0 && recorded < 8)) && prev != nil {
			recorded++
			a.history.Add("snmp:"+h.ID+":"+ifc.Name+":in", now, ifc.InBps/1e6)
			a.history.Add("snmp:"+h.ID+":"+ifc.Name+":out", now, ifc.OutBps/1e6)
		}
	}
	for _, al := range a.alerts {
		if !al.Active { continue }
		if strings.HasPrefix(al.Key, "snmp:"+h.ID+":if:") && !keep[al.Key] {
			a.resolveLocked(al.Key, fmt.Sprintf("%s: канал снова работает", cl.Name), false)
		}
		if (al.Key == "snmp:"+h.ID+":cpu" || al.Key == "snmp:"+h.ID+":memory" || al.Key == "snmp:"+h.ID+":temperature" || strings.HasPrefix(al.Key, "snmp:"+h.ID+":storage:")) && !keep[al.Key] {
			a.resolveLocked(al.Key, fmt.Sprintf("%s: показатели SNMP вернулись в норму", cl.Name), false)
		}
	}
	a.snmpAnomaliesLocked(cl, &h, res, s, now)
	st.SNMP = res
}

func kindName(k string) string {
	switch k {
	case "server":
		return "Сервер"
	case "router":
		return "Роутер"
	case "switch":
		return "Коммутатор"
	case "nas":
		return "NAS"
	case "camera":
		return "IP-камера"
	case "nvr":
		return "Видеорегистратор NVR/DVR"
	case "ip_pbx":
		return "IP-АТС / IP-станция"
	case "ip_phone":
		return "IP-телефон"
	case "pc":
		return "Компьютер"
	case "esxi":
		return "Хост VMware ESXi"
	case "bmc":
		return "iDRAC / iLO (BMC)"
	case "ups":
		return "ИБП"
	case "printer":
		return "Принтер / МФУ"
	}
	return "Устройство"
}

// findClient returns a client by ID (lock must be held).
func (a *App) findClient(id string) *Client {
	for _, c := range a.data.Clients {
		if c.ID == id {
			return c
		}
	}
	return nil
}

func (a *App) sortedClients() []*Client {
	cs := append([]*Client(nil), a.data.Clients...)
	sort.SliceStable(cs, func(i, j int) bool { return strings.ToLower(cs[i].Name) < strings.ToLower(cs[j].Name) })
	return cs
}
