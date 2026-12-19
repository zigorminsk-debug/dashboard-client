package agent

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/updater"
	"github.com/zigorminsk-debug/dashboard-client/internal/version"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

// The local console of the agent (1.0.43): «NetMonitorAgent.exe console»
// (Start menu → «Zentrix CSL Agent — локальная консоль»). The administrator
// runs it on a main agent at the client to see and fix on site what Zentrix CSL
// shows from afar: the connection of this agent, its settings and service,
// the agents of the network behind it (their state, commands to them,
// installation and reinstallation of agents on the computers of the LAN).
//
//   - a web page in the browser of this computer, served by this process
//     (not by the service) on 127.0.0.1 only, on a random port;
//   - the process needs administrator rights (the agent folder and the
//     service are closed to ordinary users) and lives while its window is
//     open;
//   - access only with the one-time secret of the address the console opens
//     (then an HttpOnly cookie); the Host header must be 127.0.0.1:<port>
//     (DNS rebinding) and every change needs the X-ZentrixCSL-Console header
//     (another site in the browser cannot send it without CORS);
//   - every change is written to agent.log and sent to the Zentrix CSL journal
//     (report.ConsoleEvent): what was done on site stays visible;
//   - 1.0.45: a login and password of an account created in Zentrix CSL, when
//     Zentrix CSL has sent accounts to this agent (consoleauth.go).

//go:embed console.html
var consoleHTML []byte

const (
	consoleCookie = "nmconsole"
	consoleHeader = "X-ZentrixCSL-Console"
	consoleIdle   = 12 * time.Hour // the console closes itself when forgotten
)

// consoleSvc: the Windows service calls (replaced in tests).
var consoleSvc = struct {
	state       func(string) string
	start, stop func(string) error
}{winapi.ServiceState, winapi.StartService, winapi.StopService}

// consoleNetPrivate: sets the network profile of an adapter to «Private»
// (console_windows.go; a variable for the tests).
var consoleNetPrivate = setNetPrivate

// consoleScan: the LAN scan of the console over the given networks (a
// variable for the tests).
var consoleScan = func(ctx context.Context, nets []*net.IPNet) []report.LanDevice { return ScanLAN(ctx, nets) }

// parseScanNets: the networks typed by hand in the console (1.0.100) —
// a VPN subnet the adapters of this computer do not belong to (Radmin VPN
// and the like are skipped by LocalNets on purpose). CIDR of IPv4, no more
// than maxScanHosts addresses each: a sweep of a huge range would hang the
// scan for minutes.
func parseScanNets(list []string) ([]*net.IPNet, error) {
	if len(list) == 0 {
		return nil, nil
	}
	if len(list) > 6 {
		return nil, fmt.Errorf("не больше 6 сетей за раз")
	}
	var out []*net.IPNet
	seen := map[string]bool{}
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		ip, n, err := net.ParseCIDR(s)
		if err != nil || ip.To4() == nil || len(n.IP) != net.IPv4len {
			return nil, fmt.Errorf("«%s» — не похоже на сеть: укажите IPv4-сеть с маской, например 26.1.2.0/24", s)
		}
		ones, bits := n.Mask.Size()
		if bits != 32 || ones < 8 || ones > 30 {
			return nil, fmt.Errorf("«%s» — нужна маска от /8 до /30, например 26.1.2.0/24", s)
		}
		if hosts := 1 << (32 - ones); hosts > maxScanHosts {
			return nil, fmt.Errorf("сеть %s — %d адресов, сканер берёт не больше %d (маска /22 или уже)", s, hosts, maxScanHosts)
		}
		if !seen[n.String()] {
			seen[n.String()] = true
			out = append(out, n)
		}
	}
	return out, nil
}

// consoleCheck: the connection check (a variable for the tests).
var consoleCheck = CheckLink

// ConsoleOptions: «NetMonitorAgent.exe console».
type ConsoleOptions struct {
	Listen      string // default 127.0.0.1:0 (a random free port)
	OpenBrowser bool
	Out         io.Writer // where the address is printed
}

type console struct {
	token   string
	host    string // 127.0.0.1:<port> — the expected Host header
	user    string
	started time.Time
	inst    *installer
	quit    chan struct{}
	once    sync.Once

	mu       sync.Mutex
	lastUse  time.Time
	auth     consoleAuthState // the login (consoleauth.go)
	scanning bool
	scan     []report.LanDevice
	scanAt   time.Time
	scanNets []string
}

func newConsole(host string) *console {
	who := ""
	if u, err := user.Current(); err == nil {
		who = u.Username
	}
	return &console{token: newConsoleID() + newConsoleID(), host: host, user: who, started: time.Now(),
		inst: newInstaller(), quit: make(chan struct{}), lastUse: time.Now()}
}

// RunConsole serves the local console until it is closed (the «Выйти»
// button, stop, or 12 hours without use).
func RunConsole(o ConsoleOptions, stop <-chan struct{}) error {
	listen := o.Listen
	if listen == "" {
		listen = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return fmt.Errorf("локальная консоль не запущена: %v", err)
	}
	defer ln.Close()
	c := newConsole(ln.Addr().String())
	if o.Listen != "" && !strings.HasPrefix(o.Listen, "127.0.0.1:") {
		c.host = "" // a test listener on another address: any Host
	}
	srv := &http.Server{Handler: c, ReadHeaderTimeout: 10 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	go srv.Serve(ln)
	defer srv.Close()
	u := "http://" + ln.Addr().String() + "/?t=" + c.token
	if o.Out != nil {
		how := "открыта в браузере"
		if !o.OpenBrowser {
			how = "— откройте в браузере этого компьютера"
		}
		fmt.Fprintf(o.Out, "\nЛокальная консоль Zentrix CSL Agent %s %s:\n  %s\n\n"+
			"Адрес действует, пока открыто это окно (Ctrl+C или «Выйти» в консоли — закрыть).\n"+
			"Все изменения записываются в журнал агента и в журнал Zentrix CSL.\n", version.Version, how, u)
	}
	log.Printf("Локальная консоль запущена (%s)", orDashA(c.user))
	if o.OpenBrowser {
		winapi.OpenURL(u)
	}
	touch := time.NewTicker(5 * time.Second)
	defer touch.Stop()
	c.touchActive()
	for {
		select {
		case <-stop:
			return nil
		case <-c.quit:
			log.Printf("Локальная консоль закрыта")
			return nil
		case <-touch.C:
			c.touchActive()
			c.mu.Lock()
			idle := time.Since(c.lastUse)
			c.mu.Unlock()
			if idle > consoleIdle {
				log.Printf("Локальная консоль закрыта: не использовалась %v", consoleIdle)
				return nil
			}
		}
	}
}

// touchActive tells the service that a console runs (console-state.json).
func (c *console) touchActive() {
	p := filepath.Join(Dir(), consoleActiveFile)
	now := time.Now()
	if os.Chtimes(p, now, now) != nil {
		writeFileAtomic(p, []byte("1"), 0o600)
	}
}

func (c *console) authorized(r *http.Request) bool {
	ck, err := r.Cookie(consoleCookie)
	return err == nil && subtle.ConstantTimeCompare([]byte(ck.Value), []byte(c.token)) == 1
}

// consoleWriter: the handler's writes, remembered — the panic guard answers
// only while nothing has been sent yet.
type consoleWriter struct {
	http.ResponseWriter
	wrote bool
}

func (w *consoleWriter) WriteHeader(code int) {
	w.wrote = true
	w.ResponseWriter.WriteHeader(code)
}

func (w *consoleWriter) Write(b []byte) (int, error) {
	w.wrote = true
	return w.ResponseWriter.Write(b)
}

func (c *console) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cw := &consoleWriter{ResponseWriter: w}
	w = cw
	// a panic used to close the connection without an answer: the page showed
	// «Failed to fetch» and «Консоль недоступна» with no hint. Now the stack
	// goes to agent.log and the page gets a plain error it can show.
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("Локальная консоль: сбой запроса %s %s: %v\n%s", r.Method, r.URL.Path, rec, debug.Stack())
			if !cw.wrote {
				consoleJSON(cw, 500, map[string]string{"error": fmt.Sprintf("сбой консоли: %v — подробности в журнале агента", rec)})
			}
		}
	}()
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if c.host != "" && r.Host != c.host && r.Host != strings.Replace(c.host, "127.0.0.1", "localhost", 1) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.URL.Path == "/" && r.URL.Query().Get("t") != "" {
		if subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("t")), []byte(c.token)) != 1 {
			http.Error(w, "Адрес консоли устарел: запустите консоль заново («NetMonitorAgent.exe console»).", http.StatusForbidden)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: consoleCookie, Value: c.token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if !c.authorized(r) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, "Нет доступа. Откройте консоль заново: «NetMonitorAgent.exe console» (от имени администратора) или ярлык «Zentrix CSL Agent — локальная консоль».")
		return
	}
	c.mu.Lock()
	c.lastUse = time.Now()
	c.mu.Unlock()
	if r.URL.Path == "/" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
		w.Write(consoleHTML)
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		http.NotFound(w, r)
		return
	}
	if r.Method == "POST" {
		if r.Header.Get(consoleHeader) != "1" {
			consoleJSON(w, 403, map[string]string{"error": "запрос не из консоли"})
			return
		}
		if o := r.Header.Get("Origin"); o != "" && c.host != "" && o != "http://"+r.Host {
			consoleJSON(w, 403, map[string]string{"error": "запрос с другого сайта"})
			return
		}
	} else if r.Method != "GET" {
		consoleJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	// the login (1.0.45): the accounts come from Zentrix CSL only
	now := time.Now()
	switch r.Method + " " + r.URL.Path {
	case "GET /api/auth":
		login, req := c.session(now, false)
		consoleJSON(w, 200, map[string]interface{}{"required": req, "login": login, "user": c.user})
		return
	case "POST /api/login":
		c.apiLogin(w, r, now)
		return
	case "POST /api/logout":
		if l := c.logout(); l != "" {
			c.event("выход из консоли")
			log.Printf("Локальная консоль: выход %s", l)
		}
		consoleJSON(w, 200, map[string]bool{"ok": true})
		return
	case "POST /api/quit":
		// closing needs no login: it changes nothing
	default:
		// the background refresh of the page does not keep an idle login alive
		if l, req := c.session(now, r.Header.Get("X-ZentrixCSL-Poll") != "1"); req && l == "" {
			consoleJSON(w, 401, map[string]interface{}{"error": "Войдите: логин и пароль выдаются в Zentrix CSL", "login": true})
			return
		}
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /api/state":
		consoleJSON(w, 200, c.state())
	case "GET /api/log":
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		consoleJSON(w, 200, map[string]interface{}{"lines": tailLog(n, r.URL.Query().Get("q")), "path": filepath.Join(Dir(), "agent.log")})
	case "GET /api/scan":
		consoleJSON(w, 200, c.scanView())
	case "GET /api/peer":
		// the full picture of an agent of the network (console-peers.json)
		ip := r.URL.Query().Get("ip")
		if net.ParseIP(ip) == nil {
			consoleJSON(w, 400, map[string]string{"error": "неверный адрес"})
			return
		}
		if d := loadPeerDetail(ip); d != nil {
			consoleJSON(w, 200, d)
			return
		}
		consoleJSON(w, 404, map[string]string{"error": "подробностей пока нет: они появятся со следующим отчётом агента (обычно в течение минуты)"})
	case "POST /api/config":
		c.apiConfig(w, r)
	case "POST /api/check":
		c.apiCheck(w, r)
	case "POST /api/service":
		c.apiService(w, r)
	case "POST /api/firewall":
		c.apiFirewall(w, r)
	case "POST /api/netprivate":
		c.apiNetPrivate(w, r)
	case "POST /api/message":
		c.apiMessage(w, r)
	case "POST /api/scan":
		c.apiScan(w, r)
	case "POST /api/install":
		c.apiInstall(w, r)
	case "POST /api/peer":
		c.apiPeer(w, r)
	case "POST /api/peer-cancel":
		c.apiPeerCancel(w, r)
	case "POST /api/quit":
		consoleJSON(w, 200, map[string]bool{"ok": true})
		c.once.Do(func() { close(c.quit) })
	default:
		consoleJSON(w, 404, map[string]string{"error": "нет такого действия"})
	}
}

// apiLogin: POST /api/login {login, password}.
func (c *console) apiLogin(w http.ResponseWriter, r *http.Request, now time.Time) {
	var req struct {
		Login    string `json:"login"`
		Password string `json:"password"`
	}
	if err := readConsoleJSON(r, &req); err != nil || len(req.Password) > 256 || len(req.Login) > 64 {
		consoleJSON(w, 400, map[string]string{"error": "неверный запрос"})
		return
	}
	login, err := c.login(req.Login, req.Password, now)
	if err != nil {
		name := strings.ToLower(strings.TrimSpace(req.Login))
		if !consoleLoginRe.MatchString(name) {
			name = "(недопустимый логин)"
		}
		if !strings.HasPrefix(err.Error(), "слишком много") && !strings.HasPrefix(err.Error(), "вход не требуется") {
			c.eventAs(c.user, "неудачный вход в консоль: "+name)
		}
		consoleJSON(w, 403, map[string]string{"error": err.Error()})
		return
	}
	c.event("вход в консоль")
	consoleJSON(w, 200, map[string]interface{}{"ok": true, "login": login})
}

func consoleJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func readConsoleJSON(r *http.Request, v interface{}) error {
	return json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(v)
}

// event writes an action of the console to agent.log and queues it for the
// Zentrix CSL journal.
func (c *console) event(text string) {
	who := c.user
	if l, _ := c.session(time.Now(), false); l != "" {
		who = l + " (" + orDashA(c.user) + ")" // the Zentrix CSL login and the Windows account
	}
	c.eventAs(who, text)
}

func (c *console) eventAs(who, text string) {
	log.Printf("Локальная консоль (%s): %s", orDashA(who), text)
	e := report.ConsoleEvent{ID: newConsoleID(), At: time.Now().UTC(), User: who, Text: text}
	b, _ := json.Marshal(e)
	name := consoleEvPrefix + e.At.Format("20060102T150405.000000000") + "-" + e.ID + ".json"
	writeFileAtomic(filepath.Join(Dir(), name), b, 0o600)
}

// ---- state ----

// consoleProblem: one finding of the overview with the action that fixes it.
type consoleProblem struct {
	Sev   string `json:"sev"` // err, warn, info
	Title string `json:"title"`
	Text  string `json:"text,omitempty"`
	Fix   string `json:"fix,omitempty"` // settings, check, svc-start, svc-restart, firewall, netprivate, peers, network
	Arg   string `json:"arg,omitempty"`
	Label string `json:"label,omitempty"`
}

type consoleConfigView struct {
	Server          string   `json:"server"`
	KeySet          bool     `json:"keySet"`
	KeyHint         string   `json:"keyHint"`
	Fingerprint     string   `json:"fingerprint"`
	Name            string   `json:"name"`
	AllowCommands   bool     `json:"allowCommands"`
	CommandsAllowed bool     `json:"commandsAllowed"`
	AutoUpdate      bool     `json:"autoUpdate"`
	Interval        int      `json:"interval"`
	RelayPort       int      `json:"relayPort"`
	Failover        []string `json:"failover"`
}

func (c *console) state() map[string]interface{} {
	now := time.Now()
	cfg, cfgErr := LoadConfig()
	svc := consoleSvc.state(ServiceName)
	host, _ := os.Hostname()
	out := map[string]interface{}{
		"version": version.Version, "host": host, "user": c.user, "dir": Dir(),
		"service": svc, "admin": winapi.IsAdmin() || !winapi.Supported, "nets": []string{},
	}
	if l, req := c.session(now, false); req {
		out["login"] = l
	}
	for _, n := range LocalNets() {
		out["nets"] = append(out["nets"].([]string), n.String())
	}
	// who is logged on to this computer (1.0.48)
	if ss, ok := userSessions(); ok {
		out["sessions"] = ss
	}
	if cfgErr != nil {
		out["configError"] = cfgErr.Error()
	}
	if cfg != nil {
		k := ""
		if len(cfg.Key) > 6 {
			k = cfg.Key[:6] + "…"
		}
		fo := cfg.Failover
		if fo == nil {
			fo = []string{}
		}
		out["config"] = consoleConfigView{Server: cfg.Server, KeySet: cfg.Key != "", KeyHint: k, Fingerprint: cfg.Fingerprint,
			Name: cfg.Name, AllowCommands: cfg.AllowCommands, CommandsAllowed: cfg.CommandsAllowed(), AutoUpdate: cfg.AutoUpdate,
			Interval: cfg.Interval, RelayPort: cfg.RelayPort, Failover: fo}
	}
	link := LoadLink()
	out["link"] = link
	bs, age := loadConsoleState(now)
	alive := bs != nil && age < 20*time.Second
	out["bridgeAge"] = int(age / time.Second)
	out["bridgeAlive"] = alive
	if bs == nil || age > 10*time.Minute {
		bs = nil
	}
	out["bridge"] = bs
	// commands still in the queue (the service may not have written them yet)
	queued := map[string]bool{}
	if bs != nil {
		for _, x := range bs.Commands {
			queued[x.ID] = true
		}
	}
	extra := []ConsoleCmdState{}
	paths, _ := filepath.Glob(filepath.Join(Dir(), consoleCmdPrefix+"*.json"))
	for _, p := range paths {
		var x consoleCmd
		if b, err := os.ReadFile(p); err == nil && json.Unmarshal(b, &x) == nil && !queued[x.ID] {
			extra = append(extra, ConsoleCmdState{ID: x.ID, IP: x.IP, Action: x.Action, Arg: x.Arg, User: x.User, At: x.At, Stage: "queued"})
		}
	}
	out["queued"] = extra
	var rep report.Report
	c.inst.attach(&rep)
	inst := rep.Installs
	if inst == nil {
		inst = []report.InstallState{}
	}
	sort.Slice(inst, func(i, j int) bool { return inst[i].At.After(inst[j].At) })
	out["installs"] = inst
	out["problems"] = consoleProblems(cfg, cfgErr, svc, link, bs, alive, now.Sub(c.started) > 15*time.Second, now)
	return out
}

// loadConsoleState reads console-state.json and its age.
func loadConsoleState(now time.Time) (*ConsoleState, time.Duration) {
	b, err := os.ReadFile(filepath.Join(Dir(), consoleStateFile))
	if err != nil {
		return nil, 0
	}
	var st ConsoleState
	if json.Unmarshal(b, &st) != nil {
		return nil, 0
	}
	return &st, now.Sub(st.At)
}

// consoleProblems: what is wrong and how to fix it, the most important first.
func consoleProblems(cfg *Config, cfgErr error, svc string, link *LinkState, bs *ConsoleState, alive, waited bool, now time.Time) []consoleProblem {
	list := []consoleProblem{}
	add := func(p consoleProblem) { list = append(list, p) }
	switch {
	case cfgErr != nil && os.IsPermission(cfgErr):
		add(consoleProblem{Sev: "err", Title: "Нет доступа к настройкам агента", Text: "Консоль запущена без прав администратора. Закройте её и запустите снова от имени администратора."})
	case cfgErr != nil:
		add(consoleProblem{Sev: "err", Title: "Файл настроек агента повреждён", Text: cfgErr.Error() + ". Сохраните настройки заново — файл будет перезаписан.", Fix: "settings", Label: "Настройки"})
	case cfg.Server == "" || cfg.Key == "":
		add(consoleProblem{Sev: "err", Title: "Не указан адрес Zentrix CSL или ключ агента", Text: "Без них агент не может отправлять отчёты. Адрес и ключ — в Zentrix CSL: «Агенты» → «Установка агента».", Fix: "settings", Label: "Указать"})
	}
	switch svc {
	case "running":
	case "not installed":
		add(consoleProblem{Sev: "err", Title: "Служба NetMonitorAgent не установлена", Text: "Установите агента заново (NetMonitorAgent-Setup) или выполните «NetMonitorAgent.exe install» от имени администратора."})
	default:
		add(consoleProblem{Sev: "err", Title: "Служба NetMonitorAgent не работает (" + svcStateText(svc) + ")", Text: "Пока служба остановлена, этот компьютер и агенты за ним не видны в Zentrix CSL.", Fix: "svc-start", Label: "Запустить службу"})
	}
	if link != nil && link.Failures > 0 {
		t := link.Hint
		if t == "" {
			t = link.LastErr
		}
		if link.LastErr != "" && link.LastErr != t {
			t += " (" + trimStr(link.LastErr, 300) + ")"
		}
		since := "ещё ни разу"
		if !link.LastOK.IsZero() {
			since = "последний отчёт доставлен " + link.LastOK.Local().Format("02.01 15:04")
		}
		add(consoleProblem{Sev: "err", Title: fmt.Sprintf("Нет связи с Zentrix CSL (%s, неудачных попыток: %d)", since, link.Failures), Text: t, Fix: "check", Label: "Проверить связь"})
	} else if svc == "running" && (link == nil || link.EverOK.IsZero() && link.LastOK.IsZero()) && cfg != nil && cfg.Server != "" {
		add(consoleProblem{Sev: "warn", Title: "Агент ещё не доставил ни одного отчёта", Text: "Нажмите «Проверить связь» — консоль объяснит, что мешает.", Fix: "check", Label: "Проверить связь"})
	}
	if svc == "running" && !alive && waited {
		add(consoleProblem{Sev: "warn", Title: "Служба не передаёт консоли своё состояние", Text: "Служба старой версии (до 1.0.43) или не отвечает. Перезапустите службу; если не помогло — обновите агента.", Fix: "svc-restart", Label: "Перезапустить службу"})
	}
	if cfg != nil && cfg.RelayPort == 0 {
		add(consoleProblem{Sev: "info", Title: "Этот агент не главный", Text: "Агенты других компьютеров сети передают данные через главного агента. Сделать этот агент главным — в Zentrix CSL: страница агента → «Сделать главным агентом»."})
	}
	if bs == nil || bs.Relay == nil {
		return list
	}
	rs := bs.Relay
	if !rs.Listening || rs.Err != "" {
		t := "Агенты сети не могут передать отчёты."
		if strings.Contains(rs.Err, "занят") {
			t += " Порт занят другой программой — смените порт главного агента в Zentrix CSL (страница агента)."
		}
		add(consoleProblem{Sev: "err", Title: "Главный агент не принимает отчёты: " + rs.Err, Text: t, Fix: "svc-restart", Label: "Перезапустить службу"})
	}
	for _, n := range rs.Nets {
		if strings.EqualFold(n.Category, "Public") {
			add(consoleProblem{Sev: "warn", Title: "Сеть «" + n.Alias + "» — общественная", Text: "В общественной сети правило брандмауэра главного агента не действует: агенты сети не достучатся до порта " + strconv.Itoa(rs.Port) + ". Сделайте сеть частной.", Fix: "netprivate", Arg: n.Alias, Label: "Сделать частной"})
		}
	}
	if rs.Rejected > 0 && strings.Contains(rs.LastReject, "неверный ключ") {
		add(consoleProblem{Sev: "warn", Title: "Отклонены отчёты с чужим ключом", Text: rs.LastReject + ". Агент на этом компьютере поставлен с ключом другого клиента — переустановите его (вкладка «Сеть» → «Установить / переустановить»).", Fix: "network", Label: "Сеть"})
	}
	for _, p := range bs.Peers {
		who := p.IP
		if p.Host != "" {
			who = p.Host + " (" + p.IP + ")"
		}
		switch {
		case p.LastErr != "":
			add(consoleProblem{Sev: "warn", Title: "Агент " + who + ": отчёт не передан", Text: p.LastErr, Fix: "peers", Label: "Агенты сети"})
		case now.Sub(p.LastSeen) > 10*time.Minute:
			add(consoleProblem{Sev: "warn", Title: "Агент " + who + " молчит с " + p.LastSeen.Local().Format("02.01 15:04"), Text: "Компьютер выключен, служба агента остановлена или агент переключён на другой адрес. Можно переустановить агента: вкладка «Сеть».", Fix: "network", Arg: p.IP, Label: "Переустановить"})
		}
		if p.Version != "" && !updater.IsDev() && updater.Newer(version.Version, p.Version) {
			add(consoleProblem{Sev: "info", Title: "Агент " + who + " версии " + p.Version + " старше главного (" + version.Version + ")", Fix: "peers", Label: "Обновить"})
		}
		if p.Version != "" && !p.CommandsEnabled {
			add(consoleProblem{Sev: "info", Title: "На " + who + " запрещены удалённые команды", Text: "Команды из консоли и из Zentrix CSL там не выполнятся. Разрешить — переустановкой агента или «NetMonitorAgent.exe config --commands true» на том компьютере."})
		}
	}
	return list
}

func svcStateText(s string) string {
	switch s {
	case "running":
		return "работает"
	case "stopped":
		return "остановлена"
	case "pending":
		return "запускается или останавливается"
	case "not installed":
		return "не установлена"
	}
	return s
}

// tailLog: the last n lines of agent.log (with agent.log.1 when short),
// filtered by q (case-insensitive).
func tailLog(n int, q string) []string {
	if n <= 0 || n > 2000 {
		n = 400
	}
	q = strings.ToLower(strings.TrimSpace(q))
	read := func(p string) []string {
		f, err := os.Open(p)
		if err != nil {
			return nil
		}
		defer f.Close()
		const max = 512 << 10
		if st, err := f.Stat(); err == nil && st.Size() > max {
			f.Seek(st.Size()-max, io.SeekStart)
		}
		b, _ := io.ReadAll(f)
		lines := strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
		var out []string
		for _, l := range lines {
			if l = strings.TrimRight(l, " "); l != "" && (q == "" || strings.Contains(strings.ToLower(l), q)) {
				out = append(out, l)
			}
		}
		return out
	}
	p := filepath.Join(Dir(), "agent.log")
	lines := read(p)
	if len(lines) < n {
		lines = append(read(p+".1"), lines...)
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	if lines == nil {
		lines = []string{}
	}
	return lines
}

// ---- actions ----

type consoleConfigReq struct {
	Server        string `json:"server"`
	Key           string `json:"key"` // empty: keep
	Fingerprint   string `json:"fingerprint"`
	Name          string `json:"name"`
	AllowCommands *bool  `json:"allowCommands"`
	Restart       bool   `json:"restart"`
}

// apply validates the form and applies it to cfg; returns what changed.
func (q consoleConfigReq) apply(cfg *Config) ([]string, error) {
	var changed []string
	srv := NormalizeServer(q.Server)
	if srv == "" {
		return nil, errors.New("укажите адрес Zentrix CSL")
	}
	u, err := url.Parse(srv)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.Path != "" || strings.ContainsAny(srv, " \"'<>") {
		return nil, errors.New("неверный адрес Zentrix CSL: пример https://26.1.2.3:8766")
	}
	fp := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(q.Fingerprint), ":", ""))
	if fp != "" {
		if b, err := hex.DecodeString(fp); err != nil || len(b) != 32 {
			return nil, errors.New("отпечаток — 64 шестнадцатеричных символа (SHA-256), можно с двоеточиями")
		}
	}
	key := strings.TrimSpace(q.Key)
	if key != "" && !installArgRe.MatchString(key) {
		return nil, errors.New("ключ содержит недопустимые символы")
	}
	name := strings.TrimSpace(q.Name)
	if len([]rune(name)) > 100 || strings.ContainsAny(name, "\r\n\x00") {
		return nil, errors.New("слишком длинное имя")
	}
	if srv != cfg.Server {
		changed = append(changed, "адрес Zentrix CSL: "+orDashA(cfg.Server)+" → "+srv)
		if fp == cfg.Fingerprint {
			fp = "" // a new server: its certificate is trusted on the first connection
		}
		cfg.Server = srv
	}
	if fp != cfg.Fingerprint {
		if fp == "" {
			changed = append(changed, "отпечаток сброшен (будет принят при первом подключении)")
		} else {
			changed = append(changed, "отпечаток "+fp[:12]+"…")
		}
		cfg.Fingerprint = fp
	}
	if key != "" && key != cfg.Key {
		changed = append(changed, "ключ агента изменён")
		cfg.Key = key
	}
	if name != cfg.Name {
		changed = append(changed, "имя: «"+name+"»")
		cfg.Name = name
	}
	if q.AllowCommands != nil && *q.AllowCommands != cfg.AllowCommands {
		changed = append(changed, map[bool]string{true: "удалённые команды разрешены", false: "удалённые команды запрещены"}[*q.AllowCommands])
		cfg.AllowCommands = *q.AllowCommands
	}
	return changed, nil
}

func (c *console) apiConfig(w http.ResponseWriter, r *http.Request) {
	var q consoleConfigReq
	if err := readConsoleJSON(r, &q); err != nil {
		consoleJSON(w, 400, map[string]string{"error": "неверный запрос"})
		return
	}
	cfg, err := LoadConfig()
	if err != nil {
		if os.IsPermission(err) {
			consoleJSON(w, 403, map[string]string{"error": err.Error()})
			return
		}
		cfg, _ = defaultConfig()
	}
	changed, err := q.apply(cfg)
	if err != nil {
		consoleJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	if len(changed) == 0 {
		consoleJSON(w, 200, map[string]interface{}{"ok": true, "message": "Изменений нет"})
		return
	}
	if err := cfg.Save(); err != nil {
		consoleJSON(w, 500, map[string]string{"error": "настройки не сохранены: " + err.Error()})
		return
	}
	c.event("настройки агента: " + strings.Join(changed, "; "))
	msg := "Сохранено. Служба применит настройки со следующим отчётом."
	if q.Restart && consoleSvc.state(ServiceName) == "running" {
		if err := restartService(); err != nil {
			msg = "Сохранено, но служба не перезапущена: " + err.Error()
		} else {
			msg = "Сохранено, служба перезапущена."
		}
	}
	consoleJSON(w, 200, map[string]interface{}{"ok": true, "message": msg})
}

// defaultConfig: the default configuration (a damaged config.json is
// replaced by the console).
func defaultConfig() (*Config, error) {
	return &Config{Interval: 60, HeavyMin: 5, AutoUpdate: true, UpdateHours: 6, AllowCommands: true}, nil
}

func restartService() error {
	consoleSvc.stop(ServiceName)
	for i := 0; i < 30 && consoleSvc.state(ServiceName) == "pending"; i++ {
		time.Sleep(500 * time.Millisecond)
	}
	return consoleSvc.start(ServiceName)
}

// CheckLink sends one quick partial report with cfg (the «check» command,
// the installer and the local console) and explains the result.
func CheckLink(cfg *Config) (int, string) {
	srv := NormalizeServer(cfg.Server)
	stop := make(chan struct{})
	defer close(stop)
	rep := NewCollector(stop).CollectLight(cfg.Name)
	reply, err := cfg.Send(rep)
	code, hint := ExplainSendError(err, srv)
	if err == nil {
		hint = fmt.Sprintf("сервер принял отчёт (клиент: %s)", orNone(reply.Client))
	}
	return code, hint
}

func (c *console) apiCheck(w http.ResponseWriter, r *http.Request) {
	var q consoleConfigReq
	readConsoleJSON(r, &q)
	cfg, err := LoadConfig()
	if err != nil {
		cfg, _ = defaultConfig()
	}
	saved := *cfg
	if strings.TrimSpace(q.Server) != "" {
		if _, err := q.apply(cfg); err != nil {
			consoleJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
	}
	cfg.DryRun()
	code, hint := consoleCheck(cfg)
	srv := NormalizeServer(cfg.Server)
	log.Printf("Локальная консоль: проверка связи с %s: %s", orDashA(srv), hint)
	out := map[string]interface{}{"ok": code == LinkOK, "code": code, "hint": hint, "server": srv}
	if code == LinkOK && saved.Fingerprint == "" && cfg.Fingerprint != "" && cfg.Server == saved.Server {
		out["fingerprint"] = cfg.Fingerprint
	}
	consoleJSON(w, 200, out)
}

func (c *console) apiService(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Action string `json:"action"`
	}
	readConsoleJSON(r, &q)
	var err error
	switch q.Action {
	case "start":
		err = consoleSvc.start(ServiceName)
	case "stop":
		err = consoleSvc.stop(ServiceName)
	case "restart":
		err = restartService()
	default:
		consoleJSON(w, 400, map[string]string{"error": "неизвестное действие"})
		return
	}
	if err != nil {
		consoleJSON(w, 500, map[string]string{"error": "служба: " + err.Error()})
		return
	}
	c.event(map[string]string{"start": "служба агента запущена", "stop": "служба агента остановлена", "restart": "служба агента перезапущена"}[q.Action])
	consoleJSON(w, 200, map[string]interface{}{"ok": true, "state": consoleSvc.state(ServiceName)})
}

func (c *console) apiFirewall(w http.ResponseWriter, r *http.Request) {
	cfg, _ := LoadConfig()
	if cfg == nil || cfg.RelayPort <= 0 {
		consoleJSON(w, 400, map[string]string{"error": "этот агент не главный: порт для агентов сети не назначен"})
		return
	}
	if msg := openRelayFirewall(cfg.RelayPort); msg != "" {
		consoleJSON(w, 500, map[string]string{"error": "брандмауэр: " + msg})
		return
	}
	c.event(fmt.Sprintf("открыт порт %d для агентов сети в брандмауэре Windows", cfg.RelayPort))
	consoleJSON(w, 200, map[string]interface{}{"ok": true, "message": fmt.Sprintf("Правило «%s» для порта %d добавлено (только локальная подсеть, профили «Домен» и «Частная»)", relayRule, cfg.RelayPort)})
}

func (c *console) apiNetPrivate(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Alias string `json:"alias"`
	}
	readConsoleJSON(r, &q)
	q.Alias = strings.TrimSpace(q.Alias)
	if q.Alias == "" || len(q.Alias) > 128 || strings.ContainsAny(q.Alias, "\r\n\x00") {
		consoleJSON(w, 400, map[string]string{"error": "неверное имя адаптера"})
		return
	}
	if err := consoleNetPrivate(q.Alias); err != nil {
		consoleJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	c.event("сеть «" + q.Alias + "» сделана частной")
	consoleJSON(w, 200, map[string]interface{}{"ok": true, "message": "Сеть «" + q.Alias + "» теперь частная. Новый профиль появится в консоли в течение 10 минут."})
}

// scanView: the last LAN scan with the agents of the network marked.
func (c *console) scanView() map[string]interface{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	list := c.scan
	if list == nil {
		list = []report.LanDevice{}
	}
	at := ""
	if !c.scanAt.IsZero() {
		at = c.scanAt.UTC().Format(time.RFC3339)
	}
	nets := c.scanNets
	if nets == nil {
		nets = []string{}
	}
	return map[string]interface{}{"running": c.scanning, "at": at, "devices": list, "nets": nets}
}

func (c *console) apiScan(w http.ResponseWriter, r *http.Request) {
	// optional «nets»: networks typed by hand (a VPN subnet the adapters of
	// this computer do not belong to); the body may be absent (older calls)
	var q struct {
		Nets []string `json:"nets"`
	}
	if r.ContentLength != 0 { // -1: chunked — read whatever comes
		if err := readConsoleJSON(r, &q); err != nil {
			consoleJSON(w, 400, map[string]string{"error": "неверный запрос"})
			return
		}
	}
	extra, err := parseScanNets(q.Nets)
	if err != nil {
		consoleJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	nets := LocalNets()
	have := map[string]bool{}
	for _, n := range nets {
		have[n.String()] = true
	}
	for _, n := range extra {
		if !have[n.String()] {
			have[n.String()] = true
			nets = append(nets, n)
		}
	}
	c.mu.Lock()
	if c.scanning {
		c.mu.Unlock()
		consoleJSON(w, 409, map[string]string{"error": "сканирование уже идёт"})
		return
	}
	c.scanning = true
	c.mu.Unlock()
	go func() {
		// a panic in the sweep must not kill the console («Failed to fetch»
		// on every request): it is logged to agent.log and the scan ends
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("Сканирование сети: сбой: %v\n%s", rec, debug.Stack())
				c.mu.Lock()
				c.scanning = false
				c.mu.Unlock()
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		list := consoleScan(ctx, nets)
		var names []string
		for _, n := range nets {
			names = append(names, n.String())
		}
		sort.Slice(list, func(i, j int) bool { return ipLess(list[i].IP, list[j].IP) })
		c.mu.Lock()
		c.scan, c.scanAt, c.scanning, c.scanNets = list, time.Now(), false, names
		c.mu.Unlock()
	}()
	consoleJSON(w, 200, map[string]bool{"ok": true})
}

func ipLess(a, b string) bool {
	x, y := net.ParseIP(a).To4(), net.ParseIP(b).To4()
	if x == nil || y == nil {
		return a < b
	}
	for i := range x {
		if x[i] != y[i] {
			return x[i] < y[i]
		}
	}
	return false
}

// relayInfoNow: what a new agent needs to report through this main agent.
func relayInfoNow(cfg *Config) (relayInfo, error) {
	ri := relayInfo{key: cfg.Key}
	if bs, age := loadConsoleState(time.Now()); bs != nil && age < 10*time.Minute && bs.Relay != nil && bs.Relay.Listening {
		ri.port, ri.fp = bs.Relay.Port, bs.Relay.Fingerprint
		return ri, nil
	}
	if cfg.RelayPort <= 0 {
		return ri, errors.New("этот агент не главный: сначала сделайте его главным в Zentrix CSL (страница агента → «Сделать главным агентом»)")
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(Dir(), "relay-cert.pem"), filepath.Join(Dir(), "relay-key.pem"))
	if err != nil || len(cert.Certificate) == 0 {
		return ri, errors.New("главный агент ещё не создал сертификат — запустите службу и подождите минуту")
	}
	sum := sha256.Sum256(cert.Certificate[0])
	ri.port, ri.fp = cfg.RelayPort, hex.EncodeToString(sum[:])
	return ri, nil
}

func (c *console) apiInstall(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Targets  []string `json:"targets"`
		User     string   `json:"user"`
		Password string   `json:"password"`
	}
	if err := readConsoleJSON(r, &q); err != nil {
		consoleJSON(w, 400, map[string]string{"error": "неверный запрос"})
		return
	}
	cfg, err := LoadConfig()
	if err != nil {
		consoleJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	ri, err := relayInfoNow(cfg)
	if err != nil {
		consoleJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	task := report.InstallTask{}
	seen := map[string]bool{}
	for _, t := range q.Targets {
		t = strings.TrimSpace(t)
		if t == "" || seen[strings.ToLower(t)] {
			continue
		}
		seen[strings.ToLower(t)] = true
		task.Batch = append(task.Batch, report.InstallTarget{ID: newConsoleID(), Target: t})
	}
	if len(task.Batch) == 0 {
		consoleJSON(w, 400, map[string]string{"error": "укажите компьютеры"})
		return
	}
	arg, _ := json.Marshal(task)
	cmd := report.Command{ID: consoleIDPrefix + newConsoleID(), Action: "install-agent", Arg: string(arg),
		Cred: &report.Credential{User: strings.TrimSpace(q.User), Password: q.Password}}
	q.Password = ""
	res := c.inst.start(cmd, ri)
	cmd.Cred = nil
	names := make([]string, 0, len(task.Batch))
	for _, t := range task.Batch {
		names = append(names, t.Target)
	}
	c.event(fmt.Sprintf("установка агента на %s (учётная запись %s): %s", strings.Join(names, ", "), strings.TrimSpace(q.User), res.Output))
	if !res.OK {
		consoleJSON(w, 400, map[string]string{"error": strings.TrimPrefix(res.Output, "Ошибка: ")})
		return
	}
	consoleJSON(w, 200, map[string]interface{}{"ok": true, "message": res.Output})
}

// consoleActions: the commands the console sends to the agents of the
// network — the same whitelist as Zentrix CSL's.
var consoleActions = map[string]string{
	"refresh":         "обновить данные",
	"update-agent":    "обновить агента",
	"flush-dns":       "сбросить кэш DNS",
	"clean-temp":      "очистить временные файлы",
	"reboot":          "перезагрузить компьютер (через 2 минуты)",
	"reboot-cancel":   "отменить перезагрузку",
	"service-restart": "перезапустить службу",
	"service-start":   "запустить службу",
	"service-stop":    "остановить службу",
	"msg":             "показать сообщение пользователям",
}

func (c *console) apiPeer(w http.ResponseWriter, r *http.Request) {
	var q struct {
		IP     string `json:"ip"`
		Action string `json:"action"`
		Arg    string `json:"arg"`
	}
	if err := readConsoleJSON(r, &q); err != nil {
		consoleJSON(w, 400, map[string]string{"error": "неверный запрос"})
		return
	}
	ip := net.ParseIP(strings.TrimSpace(q.IP))
	title, ok := consoleActions[q.Action]
	switch {
	case ip == nil || !lanPeer(ip):
		consoleJSON(w, 400, map[string]string{"error": "неверный адрес агента"})
		return
	case !ok:
		consoleJSON(w, 400, map[string]string{"error": "эта команда не поддерживается"})
		return
	}
	q.Arg = strings.TrimSpace(q.Arg)
	switch {
	case strings.HasPrefix(q.Action, "service-"):
		if !serviceNameRe.MatchString(q.Arg) {
			consoleJSON(w, 400, map[string]string{"error": "укажите имя службы"})
			return
		}
	case q.Action == "msg":
		if _, text, err := parseMsgArg(q.Arg); err != nil {
			consoleJSON(w, 400, map[string]string{"error": err.Error()})
			return
		} else {
			q.Arg = text // текст без таймаута: агент закроет окно сам через 5 минут
		}
	default:
		q.Arg = ""
	}
	cmd := consoleCmd{ID: newConsoleID(), IP: ip.String(), Action: q.Action, Arg: q.Arg, At: time.Now().UTC(), User: c.user}
	b, _ := json.Marshal(cmd)
	if err := writeNew(filepath.Join(Dir(), consoleCmdPrefix+cmd.ID+".json"), b); err != nil {
		consoleJSON(w, 500, map[string]string{"error": "команда не записана: " + err.Error()})
		return
	}
	what := title
	if q.Arg != "" {
		what += " «" + q.Arg + "»"
	}
	c.event("команда агенту " + cmd.IP + ": " + what)
	consoleJSON(w, 200, map[string]interface{}{"ok": true, "id": cmd.ID,
		"message": "Команда передастся агенту " + cmd.IP + " с его следующим отчётом (обычно в течение минуты), результат — с отчётом после неё."})
}

func (c *console) apiPeerCancel(w http.ResponseWriter, r *http.Request) {
	var q struct {
		ID string `json:"id"`
	}
	readConsoleJSON(r, &q)
	if !consoleIDRe.MatchString(q.ID) {
		consoleJSON(w, 400, map[string]string{"error": "неверный запрос"})
		return
	}
	if err := os.Remove(filepath.Join(Dir(), consoleCmdPrefix+q.ID+".json")); err != nil {
		consoleJSON(w, 409, map[string]string{"error": "команда уже передана агенту"})
		return
	}
	c.event("команда " + q.ID + " отменена до отправки")
	consoleJSON(w, 200, map[string]bool{"ok": true})
}

// apiMessage: POST /api/message {text} — «💬 Сообщение» на «Обзоре» консоли:
// показать сообщение пользователям ЭТОГО компьютера (message_windows.go).
// На компьютеры сети — через команду агента (apiPeer, действие «msg»).
func (c *console) apiMessage(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Text string `json:"text"`
	}
	if err := readConsoleJSON(r, &q); err != nil {
		consoleJSON(w, 400, map[string]string{"error": "неверный запрос"})
		return
	}
	out, err := messageToUsers(q.Text)
	c.event("сообщение пользователям этого компьютера: «" + trimStr(q.Text, 200) + "» — " + firstLine(out, err))
	if err != nil {
		consoleJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	consoleJSON(w, 200, map[string]interface{}{"ok": true, "message": out})
}

// firstLine is the result or the error for the journal.
func firstLine(out string, err error) string {
	if err != nil {
		return err.Error()
	}
	if i := strings.IndexByte(out, ';'); i > 0 {
		return out[:i]
	}
	return out
}
