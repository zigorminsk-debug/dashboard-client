package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/updater"
	"github.com/zigorminsk-debug/dashboard-client/internal/version"
)

// ErrRestart is returned by Run when the agent installed an update and
// must be restarted.
var ErrRestart = errors.New("restart required")

// AssetName is the release file this binary updates itself from.
// AssetName: имя файла агента в релизе (1.0.193 — бренд Zentrix CSL; прежние
// имена NetMonitorAgent-*.exe остались в релизе как копии-алиасы, чтобы
// установленные копии до 1.0.192 продолжали обновляться).
func AssetName() string {
	if version.Variant == "legacy" {
		return "ZentrixCSL-Agent-legacy.exe"
	}
	return "ZentrixCSL-Agent.exe"
}

// NormalizeServer turns "1.2.3.4" or "host:8766" into a full URL.
func NormalizeServer(s string) string {
	s = strings.TrimSpace(strings.TrimRight(s, "/"))
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	rest := s[strings.Index(s, "://")+3:]
	if !strings.Contains(rest, ":") {
		s += ":8766"
	}
	return s
}

func (c *Config) httpClient() *http.Client {
	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSHandshakeTimeout: 15 * time.Second,
		TLSClientConfig: &tls.Config{
			// The administrator uses a self-signed certificate; instead of a CA
			// chain we pin its SHA-256 fingerprint (trust on first use).
			InsecureSkipVerify: true,
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return errors.New("сервер не предоставил сертификат")
				}
				sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
				fp := hex.EncodeToString(sum[:])
				want := strings.ToLower(strings.ReplaceAll(c.Fingerprint, ":", ""))
				if want == "" {
					c.Fingerprint = fp
					if c.dryRun {
						return nil
					}
					if err := c.Save(); err == nil {
						log.Printf("Сохранён отпечаток сертификата сервера: %s", fp)
					}
					return nil
				}
				if fp != want {
					return fmt.Errorf("отпечаток сертификата сервера не совпадает (ожидался %s…, получен %s…). Возможна подмена сервера", fpShort(want), fpShort(fp))
				}
				return nil
			},
		},
	}
	return &http.Client{Transport: tr, Timeout: 60 * time.Second, CheckRedirect: sameOriginRedirect}
}

// sameOriginRedirect refuses redirects to another scheme, host or port
// (pentest A-27): Go keeps the Authorization header with the agent key on a
// redirect to the same host name, so «https → http» would send the key in
// clear text. Zentrix CSL itself never redirects agents.
func sameOriginRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("слишком много перенаправлений")
	}
	if len(via) > 0 && (req.URL.Scheme != via[0].URL.Scheme || req.URL.Host != via[0].URL.Host) {
		return fmt.Errorf("сервер перенаправил запрос на другой адрес (%s://%s) — отказано", req.URL.Scheme, req.URL.Host)
	}
	return nil
}

// CommandsAllowed reports whether remote commands may be executed: enabled
// in the config and the server is authenticated by a pinned TLS certificate.
func (c *Config) CommandsAllowed() bool {
	return c.AllowCommands && strings.HasPrefix(NormalizeServer(c.Server), "https://")
}

// applyCommandsSet: the administrator's master switch «Разрешать удалённые
// команды на агентах» (Настройки → «Подключение агентов») — like RelayPort,
// it arrives in every reply and the agent applies it to its own config.
// Only over TLS: commands work only through a pinned https anyway, and the
// flag must not be flip-flopped by a man in the middle. Returns true when
// the config changed and must be saved.
func (c *Config) applyCommandsSet(reply *report.Reply) bool {
	if !reply.CommandsSet || reply.AllowCommands == c.AllowCommands {
		return false
	}
	if !strings.HasPrefix(NormalizeServer(c.Server), "https://") {
		log.Printf("Сервер просит изменить «удалённые команды», но связь с Zentrix CSL без TLS — не применено")
		return false
	}
	c.AllowCommands = reply.AllowCommands
	return true
}

// Send posts a report to the administrator.
func (c *Config) Send(r *report.Report) (*report.Reply, error) {
	return c.SendTo(NormalizeServer(c.Server), r)
}

// SendTo posts a report to the given server URL (the main or a standby one).
func (c *Config) SendTo(base string, r *report.Report) (*report.Reply, error) {
	if c.Server == "" || c.Key == "" {
		return nil, errors.New("не настроены адрес сервера и ключ (выполните: NetMonitorAgent.exe config --server ... --key ...)")
	}
	if r.InitChecks == nil {
		r.InitChecks = c.InitChecks
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	json.NewEncoder(gz).Encode(r)
	gz.Close()
	req, err := http.NewRequest("POST", base+"/api/v1/report", &buf)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("Authorization", "Bearer "+c.Key)
	req.Header.Set("User-Agent", "ZentrixCSL-Agent/"+version.Version)
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(body, &e)
		if e.Error == "" {
			e.Error = strings.TrimSpace(string(body))
		}
		return nil, fmt.Errorf("сервер ответил %d: %s", resp.StatusCode, e.Error)
	}
	var rep report.Reply
	if err := json.Unmarshal(body, &rep); err != nil {
		return nil, err
	}
	return &rep, nil
}

// Run executes the reporting loop until stop is closed.
func Run(stop <-chan struct{}) error {
	updater.CleanupOld()
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	go selfHash() // computed once, in the background
	id := EnsureIdentity()
	log.Printf("Zentrix CSL Agent %s запущен. Сервер: %s. Идентификатор: %s (UUID платы: %s)", version.Version, cfg.Server, id.MachineID[:12], orNone2(id.HardwareUUID))
	col := NewCollector(stop)
	prober, scanner := NewProber(), NewScanner()
	go prober.Loop(stop)
	if !Light { // лёгкая сборка сеть не сканирует (light_on.go)
		go scanner.Loop(stop)
	}
	lanScanRequest = func() {
		select {
		case scanner.ScanNow <- struct{}{}:
		default:
		}
	}
	proberPollHW = prober.PollNow
	meter := newNetMeter()
	go meter.Loop(stop)
	lg := newLogonMonitor(Dir()) // the logon history: console and RDP (logons.go)
	lg.collect = collectLogonsOS
	var sec *secMonitor
	if Light {
		// лёгкая сборка: без монитора безопасности (угрозы, канарейки, аудит
		// процессов, журнал безопасности) — пустой монитор, attach молчит
		sec = &secMonitor{Wake: make(chan struct{}, 1)}
		sec.opts.Off = true
	} else {
		sec = newSecMonitor()
		secMon = sec
		if sec.threat != nil {
			sec.threat.logonBefore = lg.before // «кто остановил службы» → последний вход
			sec.threat.logonHist = lg.history  // знаком ли адрес входа (расследование, 1.0.289)
		}
		go sec.Loop(stop)
	}
	// Windows Update (winupdate.go): объект создаётся всегда — его Wake читает
	// select основного цикла ниже, и nil-структура паниковала при старте
	// (1.0.203: Linux-агенты в crash-loop, exit 2). Не запускается только
	// Loop (wuSupported=false на Linux: заглушка скана падала в отчёт, и сервер
	// звал «Центр обновления Windows не работает») и attach.
	wu := newWUMonitor(Dir())
	wuMon = nil // команды wu-* на Linux отвечают «недоступен» (commands.go)
	if wuSupported {
		wuMon = wu
		go wu.Loop(stop)
	}
	sw := newSWMonitor(Dir()) // installed programs and activation (software.go)
	swMon = sw
	go sw.Loop(stop)
	go lg.Loop(stop)
	ng := newNGMonitor(Dir()) // контроль локальной сети (netguard.go, 1.0.309)
	ngPlatform(ng)
	go ng.Loop(stop)
	rl := newRelay(id.MachineID) // the main agent of the network (relay.go)
	rl.setConfig(cfg)
	rl.apply(cfg.RelayPort)
	defer rl.apply(0)
	inst := newInstaller()       // remote installation of agents (install.go)
	var shortcutMain atomic.Bool // shortcuts of the console for the administrators (shortcuts.go)
	shortcutMain.Store(cfg.RelayPort > 0)
	if Light {
		// лёгкая сборка: без локальной консоли и ярлыков; ярлыки, оставшиеся
		// от полной версии (консоль, «Позвать администратора»), убираются
		go RemoveShortcuts()
	} else {
		go consoleBridge(stop, rl, inst) // the local console (console.go)
		go shortcutLoop(stop, &shortcutMain)
	}
	as := newAssist(Dir()) // «позвать администратора»: приёмник на 127.0.0.1 (assist.go)
	hm := newHelpManager() // remote support session (help.go, 1.0.67)
	as.onAbort = hm.abort  // the user can stop remote control from the call page
	if !Light {
		as.rustDeskID = col.RustDeskID // RustDesk ID — в заявку, чтобы администратор подключился кликом (1.0.99)
	}
	as.help = hm // the worker registers and polls here
	if !Light {  // лёгкая сборка: без «Позвать администратора» и удалённой помощи
		go as.Loop(stop)
	}
	var lastSend time.Time
	interval := time.Duration(cfg.Interval) * time.Second
	nextUpdate := time.Now().Add(2 * time.Minute)
	var hintAt time.Time // the last update check started by Reply.AgentLatest
	failures := 0
	var pending []report.CommandResult // command results not yet delivered
	var secLogOut *report.SecLogData   // the local security log requested by Zentrix CSL, not yet delivered
	var pendingHelp *report.HelpReport // remote support session stream to send with this report (help.go)
	link := LinkState{Version: version.Version, Started: time.Now()}
	if prev := LoadLink(); prev != nil {
		link.EverOK = prev.EverOK
		if link.EverOK.IsZero() {
			link.EverOK = prev.LastOK // written by agents ≤ 1.0.16
		}
	}
	// A newly installed agent has never reached the server: its first reports
	// are partial (no PowerShell, a few milliseconds) so that it appears in
	// Zentrix CSL within seconds; the full report follows right after.
	fresh := link.EverOK.IsZero()
	if fresh {
		log.Printf("Первый запуск: быстрый отчёт без тяжёлых данных, затем полный")
	}
	restart := false // an update was installed by command: restart once its result is delivered
	var firstFail time.Time
	var lastErr string
	watch := newWatcher()
	fo, cands := &failover{}, newCandChecker()
	client := ""
	timer := time.NewTimer(5 * time.Second) // first report shortly after start
	defer timer.Stop()
	for {
		select {
		case <-stop:
			log.Printf("Агент остановлен")
			return nil
		case <-timer.C:
		case <-prober.Wake:
		case <-scanner.Wake:
		case <-sec.Wake:
		case <-wu.Wake:
		case <-sw.Wake:
		case <-as.Wake:
		case <-ng.Wake:
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		if d := time.Since(lastSend); d < 3*time.Second {
			time.Sleep(3*time.Second - d) // a burst of state changes: one report
		}
		lastSend = time.Now()
		// reload config to pick up changes made with "config"
		if c2, err := LoadConfig(); err == nil {
			cfg = c2
		}
		rl.setConfig(cfg)
		rl.apply(cfg.RelayPort)
		shortcutMain.Store(cfg.RelayPort > 0) // the desktop shortcut of a main agent
		var rep *report.Report
		if fresh {
			rep = col.CollectLight(cfg.Name)
		} else {
			rep = col.Collect(time.Duration(cfg.HeavyMin)*time.Minute, cfg.Name)
		}
		rep.CommandsEnabled = !Light && cfg.CommandsAllowed()
		rep.HelpTargetOK = !Light
		rep.AgentVariant = version.Variant
		rep.DataDir = dataDirReport(time.Now())
		rep.ExeSHA256 = selfHash()
		rep.CommandResults = pending
		rep.Probes = prober.Results()
		scanner.Attach(rep)
		watch.attach(rep)
		rep.FailoverCapable = true
		cands.attach(rep)
		meter.attach(rep, time.Now())
		sec.attach(rep)
		if wuSupported {
			wu.attach(rep)
		}
		sw.attach(rep)
		lg.attach(rep)
		ng.attach(rep)
		as.attach(rep)
		rep.SecLog = secLogOut
		rep.Relay = rl.state()
		inst.attach(rep)
		rep.InstallBatch = !Light // accepts a list of computers in one command (install.go)
		rep.InstallLight = !Light // installs the light version on request (InstallTask.Light, 1.0.295)
		rep.Help = pendingHelp    // remote support session stream (help.go); cleared below
		pendingHelp = nil
		// logins of the local console from Zentrix CSL (consoleauth.go)
		if !Light { // лёгкая сборка: локальной консоли нет
			rep.ConsoleAuthOK, rep.ConsoleAuthRev = true, consoleAuthRev()
		}
		evs, evFiles := pendingConsoleEvents(time.Now())
		rep.ConsoleEvents = evs
		if failures > 0 {
			rep.OfflineSince, rep.FailedSends, rep.LastSendErr = firstFail, failures, lastErr
		}
		var standbys []string
		if strings.HasPrefix(NormalizeServer(cfg.Server), "https://") && cfg.Fingerprint != "" {
			standbys = cfg.Failover // only with the pinned certificate of the server
		}
		reply, err := fo.send(cfg.SendTo, NormalizeServer(cfg.Server), standbys, failures, rep)
		link.LastTry, link.SentTo = time.Now(), NormalizeServer(cfg.Server)
		hint := ""
		if err != nil {
			_, hint = ExplainSendError(err, NormalizeServer(cfg.Server))
			link.Failures, link.LastErr, link.Hint = failures+1, err.Error(), hint
		} else {
			link.Failures, link.LastErr, link.Hint, link.LastOK, link.EverOK = 0, "", "", link.LastTry, link.LastTry
		}
		saveLink(link)
		quick := false
		if err != nil {
			if failures == 0 {
				firstFail = time.Now().UTC()
			}
			lastErr = err.Error()
			failures++
			if failures == 1 || failures%10 == 0 {
				log.Printf("Ошибка отправки отчёта (%d) на %s: %s", failures, NormalizeServer(cfg.Server), hint)
			}
			watch.failed(err, rep.Hostname, client, time.Now())
		} else {
			if failures > 0 {
				log.Printf("Связь с сервером восстановлена")
			}
			failures = 0
			pending = nil
			for _, f := range evFiles {
				os.Remove(f) // the console events are in the Zentrix CSL journal now
			}
			if rep.SecLog != nil && secLogOut == rep.SecLog {
				secLogOut = nil
			}
			lg.sent() // the logon history is in Zentrix CSL
			ng.sent() // события контроля сети, отчёт и опрос папок — в Zentrix CSL
			as.sent() // the «позвать администратора» заявки are in Zentrix CSL
			// remote support session (help.go): apply the server's reply
			// (screen request, inputs, terminal, chat, end) and queue the
			// stream for the next report.
			if !Light { // лёгкая сборка: удалённой помощи нет
				pendingHelp = hm.apply(reply.Help)
				if pendingHelp != nil && (pendingHelp.Screen != "" || pendingHelp.Active) {
					quick = true // deliver the screen frame and terminal output right away
				}
			}
			if fresh {
				fresh = false
				log.Printf("Сервер Zentrix CSL принял первый отчёт (клиент: %s). Сбор полных данных…", orNone(reply.Client))
				quick = true // the full report right away
			}
			if restart {
				log.Printf("Перезапуск после обновления")
				return ErrRestart
			}
			meter.delivered()
			sw.ack(reply.SoftwareSum)
			watch.ok(rep.Hostname, time.Now())
			if reply.WatchSet {
				watch.apply(reply.Watch)
			}
			if !Light && reply.SecuritySet {
				sec.apply(reply.Security)
			}
			if !Light && reply.SecLog != nil && (secLogOut == nil || secLogOut.ID != reply.SecLog.ID) {
				secLogOut = sec.readLog(reply.SecLog)
				log.Printf("Журнал безопасности: Zentrix CSL запросил записи за %d дн. — отправка %d", secLogOut.Days, len(secLogOut.Entries))
				quick = true
			}
			// контроль локальной сети (netguard.go): настройка, журнал на
			// главном агенте, отчёт и опрос общих папок по запросу
			if reply.NetGuardSet {
				ng.setCfg(reply.NetGuard)
			}
			if ng.store(reply.NetGuardStore) {
				quick = true // подтвердить запись сразу
			}
			if reply.NetGuardQuery != nil {
				ng.startQuery(reply.NetGuardQuery)
			}
			if reply.NetGuardScan != nil {
				ng.startScan(reply.NetGuardScan, rep.Hostname)
			}
			if reply.RelaySet && reply.RelayPort != cfg.RelayPort && reply.RelayPort >= 0 && reply.RelayPort < 65536 {
				cfg.RelayPort = reply.RelayPort
				if err := cfg.Save(); err != nil {
					log.Printf("Главный агент: настройка не сохранена: %v", err)
				}
				rl.apply(cfg.RelayPort)
				quick = true // report the listener (fingerprint) right away
			}
			// ключи агентов за главным агентом (1.0.296): копия конфига —
			// прежний читает relay в своих горутинах
			if keys := cleanRelayKeys(reply.RelayKeys); reply.RelaySet && !sameKeys(keys, cfg.RelayKeys) {
				nc := *cfg
				nc.RelayKeys = keys
				cfg = &nc
				rl.setConfig(cfg)
				if err := cfg.Save(); err != nil {
					log.Printf("Главный агент: ключи агентов сети не сохранены: %v", err)
				} else if cfg.RelayPort > 0 {
					log.Printf("Главный агент: принимает ключей от Zentrix CSL — %d (ключ клиента и общий ключ)", len(keys))
				}
			}
			if cfg.applyCommandsSet(reply) {
				if err := cfg.Save(); err != nil {
					log.Printf("Настройка «удалённые команды» не сохранена: %v", err)
				} else {
					log.Printf("Удалённые команды %s (настройка Zentrix CSL «Разрешать удалённые команды на агентах»)", map[bool]string{true: "разрешены", false: "запрещены"}[cfg.AllowCommands])
				}
				quick = true // report CommandsEnabled right away
			}
			if !Light && reply.WorkstationSet {
				// сервер сообщает «ПК или сервер» (1.0.163): на серверах
				// ярлык «Позвать администратора» убирается
				setAssistPC(reply.Workstation)
			}
			if !Light && reply.ConsoleAuth != nil {
				// accounts of the local console: only from the server authenticated by
				// its pinned certificate — never over plain http
				if !consoleAuthTrusted(cfg) {
					log.Printf("Учётные записи локальной консоли не приняты: связь с Zentrix CSL без TLS с закреплённым сертификатом")
				} else if changed, err := applyConsoleAuth(reply.ConsoleAuth); err != nil {
					log.Printf("Учётные записи локальной консоли не приняты: %v", err)
				} else if changed && len(reply.ConsoleAuth.Users) == 0 {
					log.Printf("Учётные записи локальной консоли удалены в Zentrix CSL: консоль открывается без входа (с правами администратора Windows)")
				} else if changed {
					log.Printf("Учётные записи локальной консоли обновлены из Zentrix CSL (%d): %s", len(reply.ConsoleAuth.Users), consoleLogins(reply.ConsoleAuth))
				}
			}
			if reply.Client != "" {
				client = reply.Client
			}
			SetMsgClient(client) // заголовок окна сообщения: «Сообщение администратора · <клиент>» (1.0.67)
			if reply.ResetID {
				id := ResetInstance()
				log.Printf("Сервер Zentrix CSL получает отчёты от другого компьютера с таким же идентификатором (копия ВМ вместе с агентом). Создан новый идентификатор: %s", id.MachineID[:12])
				quick = true
			}
			if reply.FailoverSet && fo.active == "" && !sameList(reply.Failover, cfg.Failover) {
				cfg.Failover = reply.Failover
				if err := cfg.Save(); err == nil {
					log.Printf("Резервные серверы: %v", cfg.Failover)
				}
			}
			if reply.FailoverSet && fo.active == "" {
				cands.set(reply.Candidates)
			}
			cands.due(cfg)
			// a newer release is out: check now instead of waiting for the
			// 6-hour timer (the agent's own auto-update, not a remote command)
			if !Light && cfg.AutoUpdate && runtime.GOOS == "windows" && !updater.IsDev() && updateHint(reply.AgentLatest, version.Version, &hintAt, time.Now()) {
				log.Printf("Zentrix CSL сообщает о версии %s — проверка обновления", reply.AgentLatest)
				nextUpdate = time.Now()
			}
			if reply.Interval >= 5 {
				interval = time.Duration(reply.Interval) * time.Second
			}
			if reply.TasksSet {
				changed := SetBackupTasks(reply.BackupTasks)
				if changed {
					// Do not log paths, usernames or passwords. The count and kind
					// are enough to distinguish a routing problem from an API problem
					// on the Linux/Vinchin host.
					var kinds []string
					for _, t := range reply.BackupTasks {
						kinds = append(kinds, t.Kind+":"+t.Name)
					}
					log.Printf("Правила резервных копий получены: %d (%s)", len(reply.BackupTasks), strings.Join(kinds, ", "))
					col.ForceHeavy() // new backup folders: check them with the next report
				}
			}
			if reply.ServicesSet && SetWatchServices(reply.Services) {
				col.ForceHeavy()
			}
			if reply.ProbesSet {
				if n := len(reply.Probes); n != prober.Len() {
					log.Printf("Проверка устройств локальной сети: %d", n)
				}
				if !(strings.HasPrefix(NormalizeServer(cfg.Server), "https://") && cfg.Fingerprint != "") {
					for i := range reply.Probes {
						if h := reply.Probes[i].HW; h != nil {
							// passwords of devices only over the pinned TLS channel:
							// keep the task without them — the prober reports why
							reply.Probes[i].HW = &report.HWProbe{Kind: h.Kind, Address: h.Address, Port: h.Port, Every: h.Every}
						}
					}
				}
				prober.Set(reply.Probes)
				scanner.SetEvery(reply.LanScanMin)
			}
			if !rep.LanScanAt.IsZero() {
				scanner.Delivered(rep.LanScanAt)
			}
			for _, c := range reply.Commands {
				var res report.CommandResult
				if Light {
					// лёгкая сборка: удалённых команд нет вообще (light_on.go)
					res = report.CommandResult{ID: c.ID, Action: c.Action, Time: time.Now().UTC(), Output: LightNoCommands}
				} else if !cfg.CommandsAllowed() {
					res = report.CommandResult{ID: c.ID, Action: c.Action, Time: time.Now().UTC(),
						Output: "Удалённые команды отключены на этом сервере (allowCommands=false или нет TLS)"}
				} else {
					log.Printf("Команда администратора: %s %s", c.Action, c.Arg)
					if c.Action == "update-agent" {
						// "Обновить агент" from Zentrix CSL: check GitHub right now
						// (even with autoupdate off); restart after the result is sent
						res = updateNow(c)
						restart = restart || res.OK && strings.HasPrefix(res.Output, "Агент обновлён")
					} else if c.Action == "install-agent" {
						// remote installation through this main agent: the login is
						// used in memory only (install.go)
						ri := relayInfo{key: cfg.Key}
						if st := rl.state(); st != nil && st.Listening {
							ri.port, ri.fp = st.Port, st.Fingerprint
						}
						res = inst.start(c, ri)
					} else if c.Action == "install-agent-linux" {
						// the same over SSH to a Linux server (install_ssh.go):
						// the login is used in memory only
						ri := relayInfo{key: cfg.Key}
						if st := rl.state(); st != nil && st.Listening {
							ri.port, ri.fp = st.Port, st.Fingerprint
						}
						res = inst.startLinux(c, ri)
					} else {
						res = Execute(c, col)
					}
					log.Printf("Результат: ok=%v %s", res.OK, res.Output)
				}
				pending = append(pending, res)
			}
			if len(pending) > 0 {
				quick = true // deliver the results right away
			}
		}
		if !Light && cfg.AutoUpdate && time.Now().After(nextUpdate) {
			nextUpdate = time.Now().Add(time.Duration(cfg.UpdateHours) * time.Hour)
			if updated, err := SelfUpdate(); err != nil {
				log.Printf("Автообновление: %v", err)
			} else if updated {
				return ErrRestart
			}
		}
		wait := interval
		if quick {
			wait = 2 * time.Second
		} else if failures > 0 && interval > 30*time.Second {
			wait = 30 * time.Second // retry sooner while the server is unreachable
		} else if hm.active() {
			wait = 2 * time.Second // a remote support session is running: keep the screen and input near-real-time
		}
		timer.Reset(wait)
	}
}

// hintRetry: an update check started by Reply.AgentLatest is repeated at most
// this often (the download failed, GitHub does not show the release yet…).
const hintRetry = 30 * time.Minute

// updateHint reports whether the agent should check for an update now: the
// server knows a release newer than this agent and the last such check was
// at least hintRetry ago.
func updateHint(latest, current string, last *time.Time, now time.Time) bool {
	if latest == "" || !updater.Newer(latest, current) {
		return false
	}
	if !last.IsZero() && now.Sub(*last) < hintRetry {
		return false
	}
	*last = now
	return true
}

// updateNow runs the "update-agent" command.
func updateNow(c report.Command) report.CommandResult {
	res := report.CommandResult{ID: c.ID, Action: c.Action}
	ver, updated, err := selfUpdate()
	res.Time = time.Now().UTC()
	switch {
	case err != nil:
		res.Output = "Ошибка обновления: " + err.Error() + ". Нужен доступ к github.com по HTTPS — или главный агент / Zentrix CSL 1.0.297+ (они передают файлы релиза агентам без интернета)."
	case updated:
		res.OK, res.Output = true, "Агент обновлён с "+version.Version+" до "+ver+", перезапуск службы"
	case updater.IsDev():
		res.OK, res.Output = true, "Отладочная сборка "+version.Version+" — не обновляется"
	default:
		res.OK, res.Output = true, "Установлена последняя версия "+version.Version
	}
	return res
}

// SelfUpdate downloads and installs a newer agent from GitHub Releases.
func SelfUpdate() (bool, error) {
	_, ok, err := selfUpdate()
	return ok, err
}

func selfUpdate() (string, bool, error) {
	if updater.IsDev() {
		return "", false, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	rel, err := updater.Latest(ctx)
	if err != nil {
		// no internet on this computer: take the files through the main agent
		// it reports to (relay.go) — or from Zentrix CSL itself, its release
		// mirror (1.0.297, with the agent key); the signature is verified here
		// all the same
		if cfg, cerr := LoadConfig(); cerr == nil && cfg.Server != "" && strings.HasPrefix(NormalizeServer(cfg.Server), "https://") && cfg.Fingerprint != "" {
			cl := *cfg.httpClient()
			cl.Timeout = 0 // a large file through the main agent: the 10-minute ctx limits it
			vctx := updater.WithKey(updater.WithClient(ctx, &cl), cfg.Key)
			r2, err2 := updater.LatestVia(vctx, NormalizeServer(cfg.Server))
			if err2 == nil {
				log.Printf("Нет связи с GitHub (%v) — обновление через %s", err, cfg.Server)
				rel, err, ctx = r2, nil, vctx
			} else {
				err = fmt.Errorf("%v; через %s тоже нет: %v", err, cfg.Server, err2)
			}
		}
	}
	if err != nil {
		return "", false, err
	}
	if !updater.Newer(rel.Version(), version.Version) {
		return rel.Version(), false, nil
	}
	if runtime.GOOS == "linux" {
		// 1.0.192: Linux-агент обновляется из архива релиза (tar.gz с
		// бинарником своей архитектуры): checksum проверяет updater.Download,
		// подмена файла — как на Windows (переименование работающего бинарника).
		log.Printf("Найдена новая версия %s, загрузка %s…", rel.Version(), linuxAssetName(rel.Version()))
		exe, err := os.Executable()
		if err != nil {
			return "", false, err
		}
		if err := applyLinuxUpdate(ctx, rel, exe); err != nil {
			return "", false, err
		}
		log.Printf("Агент обновлён до версии %s, перезапуск", rel.Version())
		return rel.Version(), true, nil
	}
	log.Printf("Найдена новая версия %s, загрузка %s…", rel.Version(), AssetName())
	exe, err := os.Executable()
	if err != nil {
		return "", false, err
	}
	newExe := filepath.Join(filepath.Dir(exe), "NetMonitorAgent.new.exe")
	if err := updater.Download(ctx, rel, AssetName(), newExe); err != nil {
		return "", false, err
	}
	if err := updater.ReplaceExecutable(newExe); err != nil {
		return "", false, err
	}
	log.Printf("Агент обновлён до версии %s, перезапуск", rel.Version())
	return rel.Version(), true, nil
}

func orNone(s string) string {
	if s == "" {
		return "не назначен"
	}
	return s
}

func orNone2(s string) string {
	if s == "" {
		return "нет"
	}
	return s
}

// fpShort: the beginning of a fingerprint for messages (a short or garbled
// fingerprint in the config must not panic inside the TLS handshake).
func fpShort(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
