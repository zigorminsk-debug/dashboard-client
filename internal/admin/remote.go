package admin

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/version"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

// One main computer (the server) monitors the clients and receives the agent
// reports. Other administrators connect to it:
//
//   - Zentrix CSL installed in "workstation" mode: the local interface works as
//     usual, every API request is forwarded to the server (with the access key,
//     the server certificate is pinned), alerts are shown as Windows
//     notifications with sound on the workstation;
//   - or just a browser: https://<server>:<agent port>/ and the access key.
//
// Remote access uses the agent port (one firewall rule, the same TLS
// certificate). Every workstation has its own key (only its SHA-256 is stored)
// and a role: "full" or "view" (viewing, checks, acknowledging alerts).

// RemoteUser is a workstation / administrator allowed to connect to this server.
type RemoteUser struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Role      string    `json:"role"` // full | view
	TokenHash string    `json:"tokenHash"`
	Created   time.Time `json:"created"`
	// IPs — адреса, с которых рабочее место уже подключалось (до 20):
	// подключение с нового адреса — журнал, пуш и Telegram (1.0.274)
	IPs []string `json:"ips,omitempty"`
}

type remoteSeen struct {
	Time time.Time `json:"time"`
	IP   string    `json:"ip"`
	Via  string    `json:"via"` // workstation | browser
}

// remoteState is the connection state of a workstation.
type remoteState struct {
	Connected     bool      `json:"connected"`
	Error         string    `json:"error,omitempty"`
	LastOK        time.Time `json:"lastOk,omitempty"`
	User          string    `json:"user,omitempty"`
	Role          string    `json:"role,omitempty"`
	ServerName    string    `json:"serverName,omitempty"`
	ServerVersion string    `json:"serverVersion,omitempty"`
}

var (
	remoteMu   sync.Mutex
	remoteLast = map[string]remoteSeen{} // user ID -> last request
)

func hashToken(t string) string {
	sum := sha256.Sum256([]byte(t))
	return hex.EncodeToString(sum[:])
}

func roleName(r string) string {
	if r == "view" {
		return "просмотр"
	}
	return "полный доступ"
}

// remoteUser returns the user with the given access key.
func (a *App) remoteUser(token string) *RemoteUser {
	if len(token) < 20 {
		return nil
	}
	h := hashToken(token)
	a.mu.RLock()
	defer a.mu.RUnlock()
	for i := range a.data.Settings.RemoteUsers {
		u := a.data.Settings.RemoteUsers[i]
		if subtle.ConstantTimeCompare([]byte(u.TokenHash), []byte(h)) == 1 {
			return &u
		}
	}
	return nil
}

// remoteForbidden returns why a remote user may not call an API endpoint.
func remoteForbidden(p, method, role string) string {
	switch {
	case p == "quit" || p == "opendata" || p == "firewall" || p == "push/firewall" || p == "test/sound" || p == "test/notify" || p == "backups/open" || p == "action",
		p == "remote" || strings.HasPrefix(p, "remote/"), strings.HasPrefix(p, "local/"):
		return "это действие доступно только на самом сервере Zentrix CSL"
	}
	if role == "full" || p == "failover/hello" {
		return ""
	}
	if method == "GET" {
		if p == "export" || strings.HasPrefix(p, "transfer/") || strings.HasPrefix(p, "backups") ||
			(strings.HasPrefix(p, "router/") && (strings.Contains(p, "/file/") || strings.HasSuffix(p, "/diff"))) {
			return "недостаточно прав: у этого рабочего места роль «только просмотр»"
		}
		return ""
	}
	// operational actions of the duty administrator: check, acknowledge,
	// "taking" an alert and diagnostics change nothing in the configuration
	if method == "POST" && (p == "check" || p == "ack" || p == "take" || p == "untake" || p == "snooze" || p == "diag") {
		return ""
	}
	return "недостаточно прав: у этого рабочего места роль «только просмотр»"
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(h, "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

// remoteHandler serves the interface and the API to workstations and browsers
// (mounted on the agent port).
func (a *App) remoteHandler() http.Handler {
	static, _ := fs.Sub(webFS, "web")
	files := http.FileServer(http.FS(static))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del("X-NM-Role") // set below, never trusted from the network
		r.Header.Del("X-NM-User")
		r.Header.Del("X-NM-UID")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Frame-Options", "DENY")
		securityHeaders(w, "'none'")
		w.Header().Set("X-ZentrixCSL-Version", version.Version)
		s := a.Settings()
		isAPI := strings.HasPrefix(r.URL.Path, "/api/")
		if !s.RemoteAllow {
			if isAPI {
				writeErr(w, 403, "на сервере Zentrix CSL выключено подключение рабочих мест (Настройки → Сервер и рабочие места)")
				return
			}
			remotePage(w, 403, "Подключение с других компьютеров выключено", "Включите его на сервере: Настройки → «Сервер и рабочие места».", false)
			return
		}
		switch r.URL.Path {
		case "/login":
			a.remoteLogin(w, r)
			return
		case "/logout":
			http.SetCookie(w, &http.Cookie{Name: "nm_remote", Value: "", Path: "/", MaxAge: -1})
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		case "/favicon.png":
			w.Header().Set("Content-Type", "image/png")
			w.Write(favicon)
			return
		}
		tok, via := bearer(r), "workstation"
		if tok == "" {
			if c, err := r.Cookie("nm_remote"); err == nil {
				tok, via = c.Value, "browser"
			}
		}
		u := a.remoteUser(tok)
		if u == nil {
			if tok != "" {
				time.Sleep(time.Second) // slow down key guessing
			}
			if isAPI || via == "workstation" && tok != "" {
				writeErr(w, 401, "неверный ключ доступа — возможно, рабочее место удалено на сервере")
				return
			}
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		a.touchRemote(u, r, via)
		if !isAPI {
			// index.html с версией в query у /app.js — как в guiHandler: вкладка
			// браузера на другом компьютере тоже сообщает о своём устаревании
			// (1.0.60). Cache-Control: no-store и так не даёт браузеру кэшировать.
			if r.URL.Path != "/" && r.URL.Path != "/index.html" {
				files.ServeHTTP(w, r)
				return
			}
			b, err := fs.ReadFile(webFS, "web/index.html")
			if err != nil {
				http.Error(w, "нет интерфейса", 500)
				return
			}
			html := strings.Replace(string(b), `<script src="/app.js"></script>`,
				`<script src="/app.js?v=`+version.Version+`"></script>`, 1)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write([]byte(html))
			return
		}
		if via == "browser" && r.Method != "GET" && r.Header.Get("X-ZentrixCSL") != "1" {
			http.Error(w, "csrf", http.StatusForbidden)
			return
		}
		p := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/"), "/")
		if p == "local/info" {
			host, _ := os.Hostname()
			writeJSON(w, map[string]interface{}{"mode": "remote", "via": via, "user": u.Name, "role": u.Role, "serverName": host, "version": version.Version})
			return
		}
		if msg := remoteForbidden(p, r.Method, u.Role); msg != "" {
			writeErr(w, 403, msg)
			return
		}
		r.Header.Set("X-NM-Role", u.Role)
		r.Header.Set("X-NM-User", url.QueryEscape(u.Name))
		r.Header.Set("X-NM-UID", u.ID)
		a.apiRouter(w, r)
	})
}

// touchRemote remembers the last request of a user and logs new connections.
func (a *App) touchRemote(u *RemoteUser, r *http.Request, via string) {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	now := time.Now()
	remoteMu.Lock()
	prev, ok := remoteLast[u.ID]
	remoteLast[u.ID] = remoteSeen{Time: now, IP: ip, Via: via}
	remoteMu.Unlock()
	if !ok || prev.IP != ip || now.Sub(prev.Time) > time.Hour {
		how := "рабочее место Zentrix CSL"
		if via == "browser" {
			how = "браузер"
		}
		text := fmt.Sprintf("%s, адрес %s, права: %s", how, ip, roleName(u.Role))
		a.mu.Lock()
		if a.remoteNewIPLocked(u.ID, ip) {
			a.securityNoticeLocked("Подключение к серверу с нового адреса: "+u.Name,
				text+". Если это не вы — ключ рабочего места украден: удалите его (Настройки → «Сервер и рабочие места») и проверьте этот компьютер на вирусы.")
		} else {
			a.logLocked("info", "", "Подключение к серверу: "+u.Name, text)
		}
		a.mu.Unlock()
	}
}

// remoteNewIPLocked запоминает адрес рабочего места; true — адрес новый, а
// рабочее место уже подключалось раньше с других адресов (первое
// подключение после создания ключа — не событие).
func (a *App) remoteNewIPLocked(uid, ip string) bool {
	for i := range a.data.Settings.RemoteUsers {
		u := &a.data.Settings.RemoteUsers[i]
		if u.ID != uid {
			continue
		}
		for _, x := range u.IPs {
			if x == ip {
				return false
			}
		}
		first := len(u.IPs) == 0
		u.IPs = append(u.IPs, ip)
		if len(u.IPs) > 20 {
			u.IPs = append([]string(nil), u.IPs[len(u.IPs)-20:]...)
		}
		a.requestSave()
		return !first
	}
	return false
}

func remotePage(w http.ResponseWriter, code int, title, text string, form bool) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	f := ""
	if form {
		f = `<form method="post" action="/login"><input name="key" type="password" autofocus placeholder="Ключ доступа" autocomplete="current-password"><button>Войти</button></form>
<p class="m">Ключ выдаёт администратор на сервере: Настройки → «Сервер и рабочие места» → «Добавить рабочее место». Можно вставить строку подключения целиком.</p>`
	}
	fmt.Fprintf(w, `<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Zentrix CSL</title><link rel="icon" href="/favicon.png">
<style>body{font-family:Segoe UI,system-ui,sans-serif;background:#0f1722;color:#e6edf3;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0}
.b{background:#16202e;border:1px solid #243246;border-radius:12px;padding:28px 30px;max-width:420px;width:calc(100%% - 40px)}h2{margin:0 0 6px;display:flex;gap:10px;align-items:center}h2 img{width:28px}
p{color:#9fb0c3}.m{font-size:12px}input{width:100%%;box-sizing:border-box;padding:10px 12px;border-radius:8px;border:1px solid #2c3d55;background:#0f1722;color:#e6edf3;font-size:14px;margin:8px 0}
button{width:100%%;padding:10px;border:0;border-radius:8px;background:#2ee8a5;color:#06281b;font-weight:600;font-size:14px;cursor:pointer}</style>
<div class="b"><h2><img src="/favicon.png" alt="">Zentrix CSL</h2><p><b style="color:#e6edf3">%s</b><br>%s</p>%s</div></html>`, html.EscapeString(title), html.EscapeString(text), f)
}

func (a *App) remoteLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		remotePage(w, 200, "Вход на сервер мониторинга", "Введите ключ доступа этого рабочего места.", true)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	key := strings.TrimSpace(r.FormValue("key"))
	if c, err := parseConnect(key); err == nil {
		key = c.token
	}
	u := a.remoteUser(key)
	if u == nil {
		time.Sleep(time.Second)
		remotePage(w, 401, "Неверный ключ доступа", "Проверьте ключ или попросите администратора сервера создать новый.", true)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "nm_remote", Value: key, Path: "/", HttpOnly: true, Secure: r.TLS != nil,
		SameSite: http.SameSiteStrictMode, Expires: time.Now().AddDate(0, 0, 30)})
	http.Redirect(w, r, "/", http.StatusFound)
}

// ---------------------------------------------------------------- management on the server

func (a *App) connectString(token string) (string, string) {
	a.mu.RLock()
	info := a.agentInfoLocked()
	tlsOn := a.data.Settings.AgentTLS
	port := a.data.Settings.AgentPort
	a.mu.RUnlock()
	addr, _ := info["address"].(string)
	if addr == "" {
		addr = "127.0.0.1"
	}
	q := url.Values{}
	q.Set("t", token)
	if tlsOn {
		_, fp, _ := loadOrCreateCert(a.dir)
		q.Set("fp", fp)
	} else {
		q.Set("tls", "0")
	}
	hostPort := net.JoinHostPort(addr, strconv.Itoa(port))
	scheme := "https"
	if !tlsOn {
		scheme = "http"
	}
	return "nmsrv://" + hostPort + "/?" + q.Encode(), scheme + "://" + hostPort + "/"
}

func (a *App) apiRemote(w http.ResponseWriter, r *http.Request, sub string) {
	switch {
	case sub == "" && r.Method == "GET":
		a.mu.RLock()
		s := a.data.Settings
		info := a.agentInfoLocked()
		a.mu.RUnlock()
		remoteMu.Lock()
		type uv struct {
			RemoteUser
			Seen *remoteSeen `json:"seen,omitempty"`
		}
		users := []uv{}
		for _, u := range s.RemoteUsers {
			x := uv{RemoteUser: u}
			x.TokenHash = ""
			if sn, ok := remoteLast[u.ID]; ok {
				snc := sn
				x.Seen = &snc
			}
			users = append(users, x)
		}
		remoteMu.Unlock()
		_, browser := a.connectString("")
		a.mu.RLock()
		fo := a.failoverViewLocked()
		a.mu.RUnlock()
		fo["afterSec"] = s.FailoverAfterSec
		if s.FailoverAfterSec <= 0 {
			fo["afterSec"] = foDefaultAfter
		}
		writeJSON(w, map[string]interface{}{"allow": s.RemoteAllow, "users": users, "agentListen": s.AgentListen, "tls": s.AgentTLS,
			"port": s.AgentPort, "address": info["address"], "localIPs": info["localIPs"], "browserUrl": browser, "failover": fo})
	case sub == "failover" && r.Method == "POST":
		var req struct {
			Off      bool `json:"off"`
			AfterSec int  `json:"afterSec"`
		}
		if err := readJSON(r, &req); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		if req.AfterSec < 30 {
			req.AfterSec = 30
		}
		if req.AfterSec > 3600 {
			req.AfterSec = 3600
		}
		a.mu.Lock()
		s := &a.data.Settings
		if s.FailoverOff != req.Off {
			a.logLocked("info", "", map[bool]string{true: "Резервный сервер выключен", false: "Резервный сервер включён"}[req.Off], "")
		}
		s.FailoverOff, s.FailoverAfterSec = req.Off, req.AfterSec
		a.computePlanLocked(time.Now())
		a.mu.Unlock()
		a.requestSave()
		writeJSON(w, map[string]bool{"ok": true})
	case sub == "allow" && r.Method == "POST":
		var req struct {
			Allow bool `json:"allow"`
		}
		readJSON(r, &req)
		a.mu.Lock()
		a.data.Settings.RemoteAllow = req.Allow
		if req.Allow && !a.data.Settings.AgentListen {
			a.data.Settings.AgentListen = true
		}
		listen := a.agentSrv == nil
		a.logLocked("info", "", map[bool]string{true: "Подключение рабочих мест включено", false: "Подключение рабочих мест выключено"}[req.Allow], "")
		a.mu.Unlock()
		a.requestSave()
		if listen && req.Allow {
			a.restartAgentServer()
		}
		writeJSON(w, map[string]bool{"ok": true})
	case sub == "users" && r.Method == "POST":
		var req struct {
			Name string `json:"name"`
			Role string `json:"role"`
		}
		if err := readJSON(r, &req); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		req.Name = strings.TrimSpace(req.Name)
		if req.Name == "" {
			writeErr(w, 400, "укажите название рабочего места или имя администратора")
			return
		}
		if req.Role != "view" {
			req.Role = "full"
		}
		token := "nm_" + newKey() + newKey()
		u := RemoteUser{ID: newID(), Name: req.Name, Role: req.Role, TokenHash: hashToken(token), Created: time.Now()}
		a.mu.Lock()
		a.data.Settings.RemoteUsers = append(a.data.Settings.RemoteUsers, u)
		a.logLocked("info", "", "Добавлено рабочее место: "+u.Name, "Права: "+roleName(u.Role))
		a.mu.Unlock()
		a.requestSave()
		conn, browser := a.connectString(token)
		u.TokenHash = ""
		writeJSON(w, map[string]interface{}{"user": u, "token": token, "connect": conn, "browserUrl": browser})
	case strings.HasPrefix(sub, "users/") && (r.Method == "POST" || r.Method == "DELETE"):
		id := strings.TrimPrefix(sub, "users/")
		var req struct {
			Name string `json:"name"`
			Role string `json:"role"`
		}
		if r.Method == "POST" {
			readJSON(r, &req)
		}
		a.mu.Lock()
		list := a.data.Settings.RemoteUsers
		found := false
		for i := range list {
			if list[i].ID != id {
				continue
			}
			found = true
			if r.Method == "DELETE" {
				a.logLocked("info", "", "Удалено рабочее место: "+list[i].Name, "Его ключ доступа больше не действует")
				a.data.Settings.RemoteUsers = append(list[:i:i], list[i+1:]...)
			} else {
				if n := strings.TrimSpace(req.Name); n != "" {
					list[i].Name = n
				}
				if req.Role == "view" || req.Role == "full" {
					list[i].Role = req.Role
				}
			}
			break
		}
		a.mu.Unlock()
		if !found {
			writeErr(w, 404, "рабочее место не найдено")
			return
		}
		a.requestSave()
		writeJSON(w, map[string]bool{"ok": true})
	default:
		writeErr(w, 404, "not found")
	}
}

// ---------------------------------------------------------------- workstation

type connInfo struct {
	base  *url.URL // https://host:port
	token string
	fp    string
}

// parseConnect parses "nmsrv://host:port/?t=KEY&fp=SHA256[&tls=0]".
func parseConnect(s string) (*connInfo, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("вставьте строку подключения, выданную на сервере")
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "nmsrv" || u.Host == "" {
		return nil, errors.New("строка подключения должна начинаться с nmsrv:// — скопируйте её целиком на сервере (Настройки → Сервер и рабочие места)")
	}
	q := u.Query()
	c := &connInfo{token: q.Get("t"), fp: strings.ToLower(q.Get("fp"))}
	if c.token == "" {
		return nil, errors.New("в строке подключения нет ключа доступа")
	}
	scheme := "https"
	if q.Get("tls") == "0" {
		scheme = "http"
	} else if len(c.fp) != 64 {
		return nil, errors.New("в строке подключения нет отпечатка сертификата сервера")
	}
	if _, _, err := net.SplitHostPort(u.Host); err != nil {
		u.Host = net.JoinHostPort(u.Host, "8766")
	}
	c.base = &url.URL{Scheme: scheme, Host: u.Host}
	return c, nil
}

func (c *connInfo) String() string {
	q := url.Values{}
	q.Set("t", c.token)
	if c.base.Scheme == "https" {
		q.Set("fp", c.fp)
	} else {
		q.Set("tls", "0")
	}
	return "nmsrv://" + c.base.Host + "/?" + q.Encode()
}

// remoteConn talks to the server from a workstation.
type remoteConn struct {
	info   *connInfo
	client *http.Client
	proxy  *httputil.ReverseProxy
}

func newRemoteConn(ci *connInfo) *remoteConn {
	fp := ci.fp
	tr := &http.Transport{
		Proxy:                 nil, // the server is in the LAN / VPN
		DialContext:           (&net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConnsPerHost:   8,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			// the server certificate is self-signed: it is pinned by its fingerprint
			InsecureSkipVerify: true,
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return errors.New("сервер не предъявил сертификат")
				}
				sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
				if hex.EncodeToString(sum[:]) != fp {
					return errors.New("сертификат сервера не совпадает с отпечатком из строки подключения — это другой компьютер или сертификат заменён; получите новую строку подключения")
				}
				return nil
			},
		},
	}
	rc := &remoteConn{info: ci, client: &http.Client{Transport: tr, Timeout: 60 * time.Second}}
	base := ci.base
	rc.proxy = &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			req.URL.Scheme, req.URL.Host, req.Host = base.Scheme, base.Host, base.Host
			req.Header.Set("Authorization", "Bearer "+ci.token)
			req.Header.Del("Cookie")
			req.Header.Del("X-NM-Role")
			req.Header.Del("X-NM-User")
			req.Header.Del("X-NM-UID")
			req.Header.Del("X-Forwarded-For")
		},
		Transport: tr,
		ErrorLog:  log.New(io.Discard, "", 0),
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			writeErr(w, 502, "нет связи с сервером Zentrix CSL "+base.Host+": "+netErrText(err))
		},
	}
	return rc
}

func netErrText(err error) string {
	s := err.Error()
	switch {
	case strings.Contains(s, "отпечат"):
		if i := strings.Index(s, "сертификат сервера"); i >= 0 {
			return s[i:]
		}
	case strings.Contains(s, "refused") || strings.Contains(s, "actively refused"):
		return "сервер не принимает подключения (Zentrix CSL не запущен или порт закрыт брандмауэром)"
	case strings.Contains(s, "timeout") || strings.Contains(s, "deadline"):
		return "сервер не отвечает (выключен, нет сети или VPN, порт закрыт брандмауэром)"
	case strings.Contains(s, "no such host"):
		return "имя сервера не найдено в DNS"
	}
	return s
}

func (rc *remoteConn) do(ctx context.Context, method, path string, body interface{}, out interface{}) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = strings.NewReader(string(b))
	}
	req, err := http.NewRequestWithContext(ctx, method, rc.info.base.String()+"/api/"+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+rc.info.token)
	req.Header.Set("X-ZentrixCSL", "1")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := rc.client.Do(req)
	if err != nil {
		return errors.New(netErrText(err))
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if resp.StatusCode != 200 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(b, &e) == nil && e.Error != "" {
			return errors.New(e.Error)
		}
		if resp.StatusCode == 404 {
			return errors.New("по этому адресу отвечает не сервер Zentrix CSL (или старая версия без подключения рабочих мест — обновите сервер)")
		}
		return fmt.Errorf("ответ сервера: HTTP %d", resp.StatusCode)
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

// whoami checks the connection and returns the user / server info.
func (rc *remoteConn) whoami(ctx context.Context) (*remoteState, error) {
	var info struct {
		Mode       string `json:"mode"`
		User       string `json:"user"`
		Role       string `json:"role"`
		ServerName string `json:"serverName"`
		Version    string `json:"version"`
	}
	if err := rc.do(ctx, "GET", "local/info", nil, &info); err != nil {
		return nil, err
	}
	if info.Mode != "remote" {
		return nil, errors.New("по этому адресу отвечает не сервер Zentrix CSL")
	}
	return &remoteState{Connected: true, LastOK: time.Now(), User: info.User, Role: info.Role, ServerName: info.ServerName, ServerVersion: info.Version}, nil
}

// clientMode reports whether this computer is a workstation of another server.
func (a *App) clientMode() bool { return a.rc != nil }

// conn is the server this workstation works with now: the main server
// (a.rc) or a standby server while the main one is down (standby.go).
func (a *App) conn() *remoteConn {
	if c := a.curRC.Load(); c != nil {
		return c
	}
	return a.rc
}

// remoteLoop keeps the alerts of the server in memory on a workstation: the
// tray icon shows the state, new alerts produce notifications and sound.
func (a *App) remoteLoop() {
	first := true
	failures := 0
	var downSince time.Time
	downNotified := false
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		var st struct {
			Alerts  []*Alert `json:"alerts"`
			Clients []struct {
				Hosts []struct {
					ID     string      `json:"id"`
					Status *HostStatus `json:"status"`
				} `json:"hosts"`
			} `json:"clients"`
		}
		rc := a.conn()
		err := rc.do(ctx, "GET", "state", nil, &st)
		var who *remoteState
		if err == nil && (first || a.remoteInfo().User == "" || failures > 0) {
			who, _ = rc.whoami(ctx)
		}
		cancel()
		now := time.Now()
		a.mu.Lock()
		s := a.data.Settings
		if err != nil {
			failures++
			if a.rcState.Connected || first {
				log.Printf("сервер Zentrix CSL недоступен: %v", err)
			}
			// 1.0.66: обновление сервера (перезапуск) кладёт связь на ~минуту —
			// уведомления «нет связи» и звук сыпались при каждом обновлении.
			// Теперь трей и звук — только когда сервера нет НЕПРЕРЫВНО 5 минут
			// (remoteLossNotifyAfter); возврат связи остаётся заметным («Связь
			// восстановлена»), красная пилюля в интерфейсе — как раньше.
			if failures == 1 {
				downSince, downNotified = now, false
			}
			if !downNotified && now.Sub(downSince) >= remoteLossNotifyAfter {
				downNotified = true
				if a.soundAllowedLocked("") {
					winapi.PlayWav(soundWarning)
				}
				if a.tray != nil {
					a.tray.Notify("Сервер Zentrix CSL недоступен "+humanDuration(now.Sub(downSince)), trimRunes(err.Error(), 200), winapi.NotifyError)
				}
			}
			a.rcState.Connected = false
			a.rcState.Error = err.Error()
		} else {
			if failures >= 3 && a.tray != nil {
				a.tray.Notify("Связь с сервером восстановлена", rc.info.base.Host, winapi.NotifyInfo)
			}
			failures = 0
			downSince, downNotified = time.Time{}, false
			if who != nil {
				a.rcState = *who
			}
			a.rcState.Connected, a.rcState.Error, a.rcState.LastOK = true, "", now
			old := map[string]*Alert{}
			for _, al := range a.alerts {
				old[al.ID] = al
			}
			quiet := quietNow(s, now)
			sound := s.SoundEnabled && !a.soundOff && !quiet
			for _, al := range st.Alerts {
				prev := old[al.ID]
				switch {
				case al.Active && prev == nil && !first && !al.Acked && !al.Silent:
					// та же логика, что в admin-панели: критические — если не
					// отключены галкой noNotifyCritical, звонок — всегда.
					isCall := strings.HasPrefix(al.Key, "call:")
					popup := (!s.NoNotifyCritical && al.Severity == "critical") ||
						(s.NotifyWarnings && al.Severity != "critical") || isCall
					if popup && a.tray != nil {
						kind := winapi.NotifyError
						if al.Severity != "critical" {
							kind = winapi.NotifyWarning
						}
						a.tray.Notify(trimRunes(al.Title, 63), trimRunes(al.Message, 255), kind)
					}
					// заявка «позвать администратора» звучит СВОИМ сигналом (1.0.65),
					// даже в тихие часы: человек нажал кнопку — пропустить нельзя
					if strings.HasPrefix(al.Key, "call:") && s.SoundEnabled && !a.soundOff {
						winapi.PlayWav(soundCall)
					} else if sound && al.Severity == "critical" {
						winapi.PlayWav(soundAlarm)
						a.lastSound = now
					} else if sound && s.SoundOnWarning {
						winapi.PlayWav(soundWarning)
					}
				case !al.Active && prev != nil && prev.Active && !first:
					if s.NotifyRecovery && a.tray != nil {
						a.tray.Notify("✔ "+trimRunes(al.Title, 60), "Работа восстановлена", winapi.NotifyInfo)
					}
					if sound && s.SoundOnRecovery {
						winapi.PlayWav(soundRecovery)
					}
				}
			}
			a.alerts = st.Alerts
			// repeat the alarm while critical alerts are not acknowledged
			if sound && s.SoundRepeatMin > 0 && now.Sub(a.lastSound) >= time.Duration(s.SoundRepeatMin)*time.Minute {
				for _, al := range a.alerts {
					if al.Active && !al.Acked && al.Severity == "critical" && !al.Silent {
						winapi.PlayWav(soundAlarm)
						a.lastSound = now
						break
					}
				}
			}
			status := map[string]*HostStatus{}
			for _, c := range st.Clients {
				for _, h := range c.Hosts {
					if h.Status != nil {
						status[h.ID] = h.Status
					}
				}
			}
			a.status = status
			first = false
		}
		a.updateTrayLocked()
		a.mu.Unlock()
		select {
		case <-a.quit:
			return
		case <-time.After(4 * time.Second):
		}
	}
}

func (a *App) remoteInfo() remoteState {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.rcState
}

// remoteAction sends a tray command (acknowledge, check all) to the server.
func (a *App) remoteAction(path string, body interface{}) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := a.conn().do(ctx, "POST", path, body, nil); err != nil && a.tray != nil {
		a.tray.Notify("Сервер Zentrix CSL", err.Error(), winapi.NotifyWarning)
	}
}

// restartSelf starts a new copy of the program (it waits for this one to exit)
// and quits — used after switching between server and workstation.
func (a *App) restartSelf() {
	exe, err := os.Executable()
	if err != nil {
		log.Printf("restart: %v", err)
		return
	}
	var args []string
	for _, x := range os.Args[1:] {
		if x == "--wait-prev" || x == "-wait-prev" || x == "--background" || x == "-background" {
			continue
		}
		args = append(args, x)
	}
	args = append(args, "--background", "--wait-prev")
	cmd := exec.Command(exe, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		log.Printf("restart: %v", err)
		return
	}
	go func() { time.Sleep(500 * time.Millisecond); a.Quit() }()
}

// apiLocal serves the endpoints that always belong to this computer (also in
// workstation mode, where every other request goes to the server).
func (a *App) apiLocal(w http.ResponseWriter, r *http.Request, sub string) {
	switch {
	case sub == "info" && r.Method == "GET":
		if a.clientMode() {
			st := a.remoteInfo()
			out := map[string]interface{}{"mode": "client", "server": a.conn().info.base.Host, "main": a.rc.info.base.Host, "state": st, "version": version.Version,
				"sound": localSound(a.Settings())}
			if f := a.fo; f != nil {
				f.mu.Lock()
				out["failover"] = map[string]interface{}{"active": f.sb != nil, "using": f.usingName, "state": f.state, "mainDown": f.mainDown}
				f.mu.Unlock()
			}
			writeJSON(w, out)
			return
		}
		s := a.Settings()
		writeJSON(w, map[string]interface{}{"mode": "server", "remoteAllow": s.RemoteAllow, "users": len(s.RemoteUsers), "version": version.Version})
	case (sub == "test" || sub == "connect") && r.Method == "POST":
		var req struct {
			Connect string `json:"connect"`
		}
		readJSON(r, &req)
		ci, err := parseConnect(req.Connect)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		who, err := newRemoteConn(ci).whoami(ctx)
		cancel()
		if err != nil {
			writeErr(w, 400, "не удалось подключиться к "+ci.base.Host+": "+err.Error())
			return
		}
		if sub == "test" {
			writeJSON(w, who)
			return
		}
		a.mu.Lock()
		s := &a.data.Settings
		s.Role, s.RemoteServer, s.RemoteFP, s.RemoteToken = "client", ci.base.Scheme+"://"+ci.base.Host, ci.fp, ci.token
		a.logLocked("info", "", "Компьютер переключён в режим рабочего места", "Сервер: "+ci.base.Host+", пользователь: "+who.User)
		err = saveData(a.dir, a.data)
		a.mu.Unlock()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, map[string]interface{}{"ok": true, "restart": true, "who": who})
		a.restartSelf()
	case sub == "disconnect" && r.Method == "POST":
		a.mu.Lock()
		s := &a.data.Settings
		s.Role, s.RemoteToken = "", ""
		a.logLocked("info", "", "Компьютер переключён в режим сервера", "Мониторинг выполняется на этом компьютере")
		err := saveData(a.dir, a.data)
		a.mu.Unlock()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, map[string]interface{}{"ok": true, "restart": true})
		a.restartSelf()
	case sub == "push" || strings.HasPrefix(sub, "push/"):
		a.apiLocalPush(w, r, strings.TrimPrefix(strings.TrimPrefix(sub, "push"), "/"))
	case sub == "failover" || strings.HasPrefix(sub, "failover/"):
		a.apiLocalFailover(w, r, strings.TrimPrefix(strings.TrimPrefix(sub, "failover"), "/"))
	case sub == "update" && r.Method == "GET":
		// своё состояние обновления ЭТОГО компьютера: в режиме рабочего места
		// updateLoop работает локально (app.go), а UI раньше показывал состояние
		// обновления сервера и кнопками обновлял сервер (1.0.63)
		a.mu.RLock()
		u := a.update
		a.mu.RUnlock()
		writeJSON(w, u)
	case sub == "update/check" && r.Method == "POST":
		a.CheckUpdate()
		a.mu.RLock()
		u := a.update
		a.mu.RUnlock()
		writeJSON(w, u)
	case sub == "update/install" && r.Method == "POST":
		go a.InstallUpdate()
		writeJSON(w, map[string]bool{"ok": true})
	case sub == "sound" && r.Method == "POST":
		var req localSoundPrefs
		if err := readJSON(r, &req); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		a.mu.Lock()
		s := &a.data.Settings
		s.SoundEnabled, s.SoundOnWarning, s.SoundOnRecovery = req.SoundEnabled, req.SoundOnWarning, req.SoundOnRecovery
		s.NotifyWarnings, s.NotifyRecovery, s.SoundRepeatMin = req.NotifyWarnings, req.NotifyRecovery, req.SoundRepeatMin
		s.NoNotifyCritical = req.NoNotifyCritical
		s.QuietEnabled = req.QuietEnabled
		if _, ok := parseHM(req.QuietFrom); ok {
			s.QuietFrom = req.QuietFrom
		}
		if _, ok := parseHM(req.QuietTo); ok {
			s.QuietTo = req.QuietTo
		}
		s.AutoStart, s.OpenInAppWindow, s.AutoUpdate = req.AutoStart, req.OpenInAppWindow, req.AutoUpdate
		if req.UpdateHours > 0 {
			s.UpdateHours = req.UpdateHours
		}
		a.mu.Unlock()
		a.requestSave()
		a.applyAutostart()
		writeJSON(w, map[string]bool{"ok": true})
	case sub == "test/sound" && r.Method == "POST":
		var req struct {
			Kind string `json:"kind"`
		}
		readJSON(r, &req)
		if req.Kind == "call" {
			winapi.PlayWav(soundCall) // сигнал заявки «позвать администратора» (1.0.65)
		} else {
			winapi.PlayWav(soundAlarm)
			if a.tray != nil {
				a.tray.Notify("Проверка уведомлений", "Так будет выглядеть сообщение о сбое", winapi.NotifyError)
			}
		}
		writeJSON(w, map[string]bool{"ok": true})
	case sub == "quit" && r.Method == "POST":
		writeJSON(w, map[string]bool{"ok": true})
		go func() { time.Sleep(300 * time.Millisecond); a.Quit() }()
	case sub == "opendata" && r.Method == "POST":
		winapi.OpenURL(a.dir)
		writeJSON(w, map[string]bool{"ok": true})
	default:
		writeErr(w, 404, "not found")
	}
}

type localSoundPrefs struct {
	SoundEnabled    bool   `json:"soundEnabled"`
	SoundOnWarning  bool   `json:"soundOnWarning"`
	SoundOnRecovery bool   `json:"soundOnRecovery"`
	SoundRepeatMin  int    `json:"soundRepeatMin"`
	NotifyWarnings  bool   `json:"notifyWarnings"`
	NotifyRecovery  bool   `json:"notifyRecovery"`
	QuietEnabled    bool   `json:"quietEnabled"`
	QuietFrom       string `json:"quietFrom"`
	QuietTo         string `json:"quietTo"`
	AutoStart       bool   `json:"autoStart"`
	OpenInAppWindow bool   `json:"openInAppWindow"`
	AutoUpdate      bool   `json:"autoUpdate"`
	UpdateHours     int    `json:"updateHours"`

	// NoNotifyCritical — «Всплывающие уведомления о критических сбоях»
	// (собственный run — существующие выравнивания не трогаем).
	NoNotifyCritical bool `json:"noNotifyCritical"`
}

func localSound(s Settings) localSoundPrefs {
	return localSoundPrefs{s.SoundEnabled, s.SoundOnWarning, s.SoundOnRecovery, s.SoundRepeatMin, s.NotifyWarnings, s.NotifyRecovery,
		s.QuietEnabled, s.QuietFrom, s.QuietTo, s.AutoStart, s.OpenInAppWindow, s.AutoUpdate, s.UpdateHours, s.NoNotifyCritical}
}
