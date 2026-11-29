// Package admin implements the administrator application: it monitors
// client servers and routers, receives agent reports, raises alerts and
// serves the HTML user interface.
package admin

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/updater"
	"github.com/zigorminsk-debug/dashboard-client/internal/version"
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
	Via       string        `json:"via,omitempty"`
	Checks    []CheckResult `json:"checks,omitempty"`
	History   []Point       `json:"history"`
	Uptime    float64       `json:"uptime"`
	Checking  bool          `json:"checking"`
	next      time.Time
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

	status   map[string]*HostStatus // by host ID
	alerts   []*Alert
	events   []LogEvent
	agents   map[string]*AgentRec
	update   UpdateInfo
	soundOff bool // temporary mute from the tray

	tray      *winapi.Tray
	lastSound time.Time
	saveCh    chan struct{}
	agentSave chan struct{}
	quit      chan struct{}
	quitOnce  sync.Once
	agentSrv  *http.Server
	guiURL    string
	certFP    string
	sem       chan struct{}
	wakeCh    chan struct{}
}

// DataDir returns the default data directory (%APPDATA%\NetMonitor).
func DataDir() string {
	base, err := os.UserConfigDir()
	if err != nil {
		base = "."
	}
	return filepath.Join(base, "NetMonitor")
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
	a := &App{
		opt: opt, dir: dir, data: d,
		status:    map[string]*HostStatus{},
		agents:    map[string]*AgentRec{},
		saveCh:    make(chan struct{}, 1),
		agentSave: make(chan struct{}, 1),
		quit:      make(chan struct{}),
		sem:       make(chan struct{}, 48),
		wakeCh:    make(chan struct{}, 1),
		update:    UpdateInfo{Current: version.Version},
	}
	a.events = loadEvents(dir, 3000)
	a.loadAgents()
	saveData(dir, d) // persist generated keys/tokens
	return a, nil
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
			a.mu.RLock()
			err := saveData(a.dir, a.data)
			a.mu.RUnlock()
			if err != nil {
				log.Printf("save: %v", err)
			}
		case <-a.agentSave:
			a.saveAgents()
		case <-a.quit:
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// Run starts all services and blocks until Quit is called.
func (a *App) Run() error {
	updater.CleanupOld()
	log.Printf("NetMonitor %s запущен, данные: %s", version.Version, a.dir)
	if err := a.startGUI(); err != nil {
		return err
	}
	a.restartAgentServer()
	go a.saver()
	go a.monitorLoop()
	go a.alertLoop()
	go a.updateLoop()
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
	if a.tray != nil {
		a.tray.Remove()
	}
	log.Printf("NetMonitor остановлен")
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
					go cmd.Wait()
					return
				}
			}
		}
	}
	if err := winapi.OpenURL(url); err != nil {
		log.Printf("open UI: %v", err)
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
		if err := winapi.RegSetString(winapi.HKEY_CURRENT_USER, runKey, "NetMonitor", `"`+exe+`" --background`); err != nil {
			log.Printf("autostart: %v", err)
		}
	} else {
		winapi.RegDeleteValue(winapi.HKEY_CURRENT_USER, runKey, "NetMonitor")
	}
}

// ---------------------------------------------------------------- monitoring

func (a *App) wake() {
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
		var jobs []job
		a.mu.Lock()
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
		for id := range a.status {
			if !seen[id] {
				delete(a.status, id)
				a.resolveLocked("host:"+id, "", true)
			}
		}
		a.mu.Unlock()
		first = false
		for _, j := range jobs {
			go a.runCheck(j.c, j.h, s)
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
	interval := h.Interval
	if interval <= 0 {
		interval = s.DefaultInterval
	}
	threshold := h.FailThreshold
	if threshold <= 0 {
		threshold = s.FailThreshold
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	res := checkHost(ctx, &h, s.DefaultTimeout)
	cancel()
	now := time.Now()

	a.mu.Lock()
	defer a.mu.Unlock()
	st := a.status[h.ID]
	if st == nil {
		return
	}
	st.Checking = false
	st.LastCheck = now
	st.Checks = res.checks
	st.next = now.Add(time.Duration(interval) * time.Second)
	if res.radmin {
		// Local problem: do not blame the client; a global alert is raised.
		st.LastError = res.err
		st.Via = "radmin"
		if st.State != "down" {
			st.State = "unknown"
		}
		a.raiseLocked(alertSpec{Key: "radmin:local", Severity: "critical", Title: "Radmin VPN не подключён",
			Message: "Узлы, отслеживаемые через Radmin VPN, проверить невозможно. Запустите Radmin VPN и подключитесь к сети."})
		st.next = now.Add(15 * time.Second)
		return
	}
	if strings.EqualFold(h.Conn, "radmin") || res.via == "radmin" {
		a.resolveLocked("radmin:local", "Radmin VPN снова подключён", false)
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
	clientName := c.Name
	if res.ok {
		st.LatencyMs, st.Via, st.LastError, st.Fails = res.ms, res.via, "", 0
		if st.State != "up" {
			wasDown := st.State == "down"
			st.State, st.Since = "up", now
			if wasDown {
				a.resolveLocked("host:"+h.ID, fmt.Sprintf("%s / %s снова доступен (%s)", clientName, h.Name, viaName(res.via)), false)
			}
		}
		return
	}
	st.Fails++
	st.LastError = res.err
	st.Via = res.via
	if st.Fails >= threshold {
		if st.State != "down" {
			st.State, st.Since = "down", now
		}
		sev := "critical"
		a.raiseLocked(alertSpec{Key: "host:" + h.ID, ClientID: c.ID, HostID: h.ID, Severity: sev,
			Title:   fmt.Sprintf("%s: %s не отвечает", clientName, h.Name),
			Message: kindName(h.Kind) + ": " + res.err})
	} else {
		// confirm the failure quickly instead of waiting a full interval
		retry := 10 * time.Second
		if time.Duration(interval)*time.Second < retry {
			retry = time.Duration(interval) * time.Second
		}
		st.next = now.Add(retry)
	}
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
		return "Камера/видеорегистратор"
	case "pc":
		return "Компьютер"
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
