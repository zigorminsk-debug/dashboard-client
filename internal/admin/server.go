package admin

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"embed"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/assets"
	"github.com/zigorminsk-debug/dashboard-client/internal/devmon"
	"github.com/zigorminsk-debug/dashboard-client/internal/jsonlimit"
	"github.com/zigorminsk-debug/dashboard-client/internal/kes"
	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/updater"
	"github.com/zigorminsk-debug/dashboard-client/internal/version"
	"github.com/zigorminsk-debug/dashboard-client/internal/vpn"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

//go:embed web
var webFS embed.FS

var favicon = assets.PNG(64, assets.StyleApp)

// ---------------------------------------------------------------- GUI server

func (a *App) startGUI() error {
	s := a.Settings()
	addr := fmt.Sprintf("127.0.0.1:%d", s.GUIPort)
	if a.opt.GUIAddr != "" {
		addr = a.opt.GUIAddr
	} else if s.GUINetwork {
		// доступ с других компьютеров (LAN/VPN, 1.0.187): ссылка из трея
		// рассчитана на адрес сети, а без этой настройки панель слушала
		// только 127.0.0.1 — расширение с другой машины получало
		// «Failed to fetch», значок не показывал очередь
		addr = fmt.Sprintf("0.0.0.0:%d", s.GUIPort)
	}
	var ln net.Listener
	var err error
	for i := 0; i < 20; i++ { // the previous instance may still be exiting after an update
		ln, err = net.Listen("tcp", addr)
		if err == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err != nil {
		return fmt.Errorf("не удалось открыть порт интерфейса %s: %v", addr, err)
	}
	host := addr
	if strings.HasPrefix(host, "0.0.0.0:") {
		host = "127.0.0.1:" + strings.TrimPrefix(host, "0.0.0.0:")
	}
	a.guiURL = "http://" + host + "/?t=" + s.GUIToken
	srv := &http.Server{Handler: a.guiHandler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: maxHeaderBytes}
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("gui server: %v", err)
		}
	}()
	log.Printf("Интерфейс: http://%s/", host)
	return nil
}

func (a *App) guiHandler() http.Handler {
	static, _ := fs.Sub(webFS, "web")
	files := http.FileServer(http.FS(static))
	mux := http.NewServeMux()
	mux.HandleFunc("/api/", a.apiRouter)
	mux.HandleFunc("/favicon.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Write(favicon)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// index.html отдаётся с версией в query у /app.js: вкладка панели может
		// остаться со старым кодом (SPA не перезагружается сама) — app.js
		// сравнивает эту версию с версией сервера и просит Ctrl+F5 (1.0.57).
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
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		securityHeaders(w, "'self'")
		if !a.opt.Dev {
			tok := a.Settings().GUIToken
			// Токен в query авторизует запрос с любого Host — это доступ к
			// панели с других машин (LAN/VPN, 1.0.187): ссылка из трея и
			// расширение Zentrix CSL ИИ. Без токена работает только
			// 127.0.0.1/localhost — защита от DNS-rebinding остаётся:
			// чужая страница не знает токен, её запросы проходят проверку Host.
			tokOK := r.URL.Query().Get("t") != "" && keyEq(r.URL.Query().Get("t"), tok)
			if !tokOK {
				h := r.Host
				if hh, _, err := net.SplitHostPort(h); err == nil {
					h = hh
				}
				if h != "127.0.0.1" && h != "localhost" {
					http.Error(w, "forbidden host", http.StatusForbidden)
					return
				}
			}
			// AI-канал (aipanel.go): расширение Chrome шлёт токен в query —
			// cookie SameSite=Strict браузер не приложит к chrome-extension://,
			// а redirect ломал бы fetch. OPTIONS (CORS-preflight) пускаем без
			// токена: тела нет, отвечаем только заголовками CORS.
			aiExt := strings.HasPrefix(r.URL.Path, "/api/ai/")
			switch {
			case aiExt && r.Method == http.MethodOptions:
				// без авторизации
			case aiExt && tokOK:
				if r.Method != "GET" && r.Header.Get("X-ZentrixCSL") != "1" && r.Header.Get("X-NetMonitor") != "1" {
					// X-NetMonitor — прежний заголовок расширений до 1.0.192
					http.Error(w, "csrf", http.StatusForbidden)
					return
				}
			default:
				if tokOK {
					http.SetCookie(w, guiCookie(tok))
					a.guiLoginNotice(r) // вход с другого компьютера — журнал и пуш (phoneapprove.go)
					http.Redirect(w, r, "/", http.StatusFound)
					return
				}
				c, err := r.Cookie("nm_token")
				if err != nil || !keyEq(c.Value, tok) {
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					w.WriteHeader(http.StatusUnauthorized)
					io.WriteString(w, `<!doctype html><meta charset="utf-8"><title>Zentrix CSL</title><body style="font-family:Segoe UI,sans-serif;padding:40px;background:#0f1722;color:#e6edf3"><h2>Zentrix CSL</h2><p>Откройте панель через значок Zentrix CSL в области уведомлений (возле часов).</p></body>`)
					return
				}
				if strings.HasPrefix(r.URL.Path, "/api/") && r.Method != "GET" && r.Header.Get("X-ZentrixCSL") != "1" {
					http.Error(w, "csrf", http.StatusForbidden)
					return
				}
				if r.URL.Path == "/api/state" {
					http.SetCookie(w, guiCookie(tok)) // вход продлевается, пока панель открыта
				}
			}
		}
		r.Header.Del("X-NM-Role")
		r.Header.Del("X-NM-User")
		w.Header().Set("Cache-Control", "no-store")
		if a.rc != nil && r.URL.Path == "/api/action" && r.Method == "POST" {
			a.apiActionWorkstation(w, r) // RDP / Winbox start on this computer
			return
		}
		if a.rc != nil && strings.HasPrefix(r.URL.Path, "/api/") && !strings.HasPrefix(r.URL.Path, "/api/local/") {
			a.conn().proxy.ServeHTTP(w, r) // workstation: the data lives on the server
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// securityHeaders (security audit A-03): no MIME sniffing, no Referer with
// the panel's addresses to the sites opened from it, and a
// Content-Security-Policy: scripts only from the program's own files (no
// inline scripts and handlers, no eval), data only from the program itself,
// no plugins, forms only to itself. If a name from a client's device ever
// slipped through the escaping into the page, the browser would not run it.
// Inline styles stay allowed (style="…" in the templates: they cannot run
// code). frameAncestors: who may show the page in a frame.
func securityHeaders(w http.ResponseWriter, frameAncestors string) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", contentSecurityPolicy(frameAncestors))
}

func contentSecurityPolicy(frameAncestors string) string {
	return "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; " +
		"connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors " + frameAncestors
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func readJSON(r *http.Request, v interface{}) error {
	return json.NewDecoder(io.LimitReader(r.Body, 20<<20)).Decode(v)
}

func (a *App) apiRouter(w http.ResponseWriter, r *http.Request) {
	p := strings.TrimPrefix(r.URL.Path, "/api/")
	seg := strings.Split(strings.Trim(p, "/"), "/")
	m := r.Method
	if msg := a.standbyForbidden(strings.Trim(p, "/"), m); msg != "" {
		writeErr(w, 409, msg)
		return
	}
	// опасные функции агентов — под код Google Authenticатор (totp.go)
	if !a.totpGate(w, r, p) {
		return
	}
	// и разрешение на подключённом телефоне, если включено (phoneapprove.go)
	if !a.phoneGate(w, r, p) {
		return
	}
	switch {
	case p == "state" && m == "GET":
		writeJSON(w, a.stateJSONFor(r.Header.Get("X-NM-Role") == "view"))
	case p == "ai/ask" && m == "POST":
		a.apiAIAsk(w, r)
	case p == "ai/pending" && m == "GET":
		a.apiAIPending(w, r)
	case p == "ai/ping" && m == "GET":
		a.apiAIPing(w, r)
	case p == "ai/result" && m == "POST":
		a.apiAIResult(w, r)
	case p == "ai/clear" && m == "POST":
		a.apiAIClear(w, r)
	case p == "kes-exclusions.ps1" && m == "GET":
		// ⬇ kes-exclusions.ps1 из самой панели (1.0.259): запасной вариант
		// кнопки «⬇ Скрипт антивируса» в разделе «Безопасность» (основной —
		// exe из релиза). Текст — internal/kes (тест не даёт разойтись с
		// installer/); BOM — чтобы Windows PowerShell 5.1 читал кириллицу.
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="kes-exclusions.ps1"`)
		_, _ = w.Write([]byte("\ufeff" + kes.Script))
	case p == "clienttpls" && m == "GET":
		a.apiClientTpls(w, r)
	case p == "clienttpls" && m == "POST":
		a.apiClientTplSave(w, r)
	case len(seg) == 2 && seg[0] == "clienttpls" && m == "DELETE":
		a.apiClientTplDel(w, r, seg[1])
	case p == "clients" && m == "POST":
		a.apiSaveClient(w, r)
	case seg[0] == "local":
		a.apiLocal(w, r, strings.Join(seg[1:], "/"))
	case seg[0] == "remote":
		a.apiRemote(w, r, strings.Join(seg[1:], "/"))
	case seg[0] == "failover":
		a.apiFailover(w, r, strings.Join(seg[1:], "/"))
	case seg[0] == "help":
		a.apiHelp(w, r, strings.Join(seg[1:], "/"))
	case seg[0] == "transfer" && len(seg) == 2:
		if r.Header.Get("X-NM-Role") == "view" {
			writeErr(w, 403, "недостаточно прав")
			return
		}
		a.apiTransfer(w, r, seg[1])
	case len(seg) == 3 && seg[0] == "clients" && seg[2] == "compliance" && m == "GET":
		a.apiClientCompliance(w, seg[1])
	case len(seg) == 3 && seg[0] == "clients" && seg[2] == "network-audit" && m == "GET":
		a.apiClientNetworkAudit(w, seg[1])
	case len(seg) == 3 && seg[0] == "clients" && seg[2] == "network-devices":
		a.apiClientNetworkDevice(w, r, seg[1], "")
	case len(seg) == 4 && seg[0] == "clients" && seg[2] == "network-devices":
		a.apiClientNetworkDevice(w, r, seg[1], seg[3])
	case len(seg) == 3 && seg[0] == "clients" && seg[2] == "compliance-assets":
		a.apiClientComplianceAsset(w, r, seg[1], "")
	case len(seg) == 4 && seg[0] == "clients" && seg[2] == "compliance-assets":
		a.apiClientComplianceAsset(w, r, seg[1], seg[3])
	case len(seg) == 4 && seg[0] == "clients" && seg[2] == "network-logs" && seg[3] == "export" && m == "GET":
		a.apiClientNetworkLogExport(w, r, seg[1])
	case len(seg) == 2 && seg[0] == "clients" && m == "GET":
		a.apiGetClient(w, seg[1], r.Header.Get("X-NM-Role") == "view")
	case len(seg) == 2 && seg[0] == "clients" && m == "DELETE":
		a.apiDeleteClient(w, seg[1])
	case len(seg) == 3 && seg[0] == "clients" && seg[2] == "pause" && m == "POST":
		a.apiPause(w, r, seg[1])
	case len(seg) == 3 && seg[0] == "clients" && seg[2] == "regenkey" && m == "POST":
		a.apiRegenKey(w, seg[1])
	case len(seg) == 3 && seg[0] == "clients" && seg[2] == "msg" && m == "POST":
		// 💬 Сообщение пользователям клиента (message.go): окно с текстом на
		// всех компьютерах с агентом. Маршрута не было — обработчик отвечал
		// «not found» (1.0.66)
		a.apiClientMessage(w, r, seg[1])
	case len(seg) == 3 && seg[0] == "clients" && seg[2] == "tasks" && m == "GET":
		// 📅 вкладка «Шедулер»: инвентарь заданий планировщика без Microsoft
		a.apiClientTasks(w, r, seg[1])
	case len(seg) == 3 && seg[0] == "clients" && seg[2] == "wpi" && m == "GET":
		// ⬇ Программы (WPI, 1.0.172): кэш списка папки главного агента
		a.apiClientWPI(w, seg[1])
	case len(seg) == 4 && seg[0] == "clients" && seg[2] == "wpi" && seg[3] == "refresh" && m == "POST":
		// ⬇ Программы: перескан папки главным агентом (wpi-list)
		a.apiClientWPIRefresh(w, r, seg[1])
	case len(seg) == 4 && seg[0] == "clients" && seg[2] == "wpi" && seg[3] == "install" && m == "POST":
		// ⬇ Программы: очередь установки на выбранные компьютеры (sw-install)
		a.apiClientWPIInstall(w, r, seg[1])
	case len(seg) == 4 && seg[0] == "clients" && seg[2] == "events" && seg[3] == "report" && m == "GET":
		// 📄 интерактивный отчёт журнала клиента (eventsreport.go)
		a.apiClientEventsReport(w, r, seg[1])
	case len(seg) == 3 && seg[0] == "hosts" && seg[2] == "agent" && m == "POST":
		a.apiHostAgent(w, r, seg[1])
	case p == "check" && m == "POST":
		var req struct {
			ID string `json:"id"`
		}
		readJSON(r, &req)
		a.CheckNow(req.ID)
		writeJSON(w, map[string]bool{"ok": true})
	case p == "take" && m == "POST":
		var req struct {
			ID string `json:"id"`
		}
		readJSON(r, &req)
		who, _ := url.QueryUnescape(r.Header.Get("X-NM-User"))
		if who == "" {
			who = localAdminName()
		}
		if !a.TakeAlert(req.ID, who, "ui") {
			writeErr(w, 400, "тревога не найдена или уже закрыта")
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	case (p == "untake" || p == "snooze") && m == "POST":
		var req struct {
			ID      string `json:"id"`
			Minutes int    `json:"minutes"`
		}
		readJSON(r, &req)
		who, _ := url.QueryUnescape(r.Header.Get("X-NM-User"))
		if who == "" {
			who = localAdminName()
		}
		if p == "untake" {
			if !a.UntakeAlert(req.ID, who) {
				writeErr(w, 400, "тревога не найдена, закрыта или не в работе")
				return
			}
			writeJSON(w, map[string]bool{"ok": true})
			return
		}
		until, ok := a.SnoozeAlert(req.ID, req.Minutes, who)
		if !ok {
			writeErr(w, 400, "тревога не найдена или уже закрыта")
			return
		}
		writeJSON(w, map[string]interface{}{"ok": true, "until": until})
	case p == "exceptions" && m == "GET":
		writeJSON(w, a.exceptionsJSON())
	case p == "diag" && m == "POST":
		var req struct {
			ID string `json:"id"`
		}
		readJSON(r, &req)
		d, err := a.DiagNow(req.ID)
		if err != nil {
			writeErr(w, 404, err.Error())
			return
		}
		writeJSON(w, d)
	case len(seg) == 2 && seg[0] == "diag" && m == "GET":
		d := a.diagFor(seg[1])
		if d == nil {
			writeErr(w, 404, "диагностика ещё не выполнялась")
			return
		}
		writeJSON(w, d)
	case p == "watch" && m == "GET":
		a.apiWatch(w)
	case p == "mute" && m == "POST":
		var mreq struct {
			ID       string `json:"id"`
			Title    string `json:"title"`
			ClientID string `json:"clientId"`
		}
		if err := readJSON(r, &mreq); err != nil || strings.TrimSpace(mreq.Title) == "" {
			writeErr(w, 400, "нужна тревога")
			return
		}
		a.mu.Lock()
		k := alertMuteKey(mreq.ClientID, mreq.Title)
		has := false
		for _, m := range a.data.Settings.AlertMuted {
			if m == k {
				has = true
			}
		}
		if !has {
			a.data.Settings.AlertMuted = append(a.data.Settings.AlertMuted, k)
			a.requestSave()
		}
		var keys []string
		for _, al := range a.alerts {
			if al.Active && al.Title == mreq.Title && al.ClientID == mreq.ClientID {
				keys = append(keys, al.Key)
			}
		}
		for _, key := range keys {
			a.resolveLocked(key, "ложное срабатывание — скрыто кнопкой «Не показывать»", true)
		}
		a.mu.Unlock()
		writeJSON(w, map[string]interface{}{"ok": true, "hidden": len(keys)})
	case p == "ack" && m == "POST":
		var req struct {
			ID string `json:"id"`
		}
		readJSON(r, &req)
		a.Ack(req.ID)
		// «Подтвердить» у одной тревоги в панели — сработка легитимна для
		// всех клиентов (legit.go, 1.0.266). «Подтвердить все» (id пустой)
		// и Telegram-кнопка только подтверждают, без занесения в базу.
		closed := 0
		if req.ID != "" {
			a.mu.Lock()
			closed, _ = a.legitimizeAlertLocked(req.ID)
			a.mu.Unlock()
		}
		writeJSON(w, map[string]interface{}{"ok": true, "closed": closed})
	case p == "push" || strings.HasPrefix(p, "push/"):
		a.apiPush(w, r, p) // пуш на телефон (push.go)
	case p == "alerts/legit" && m == "GET":
		a.apiAlertLegit(w, r, false)
	case p == "alerts/legit/remove" && m == "POST":
		a.apiAlertLegit(w, r, true)
	case p == "hw-notes/hidden" && m == "GET":
		a.apiHWNotes(w, r, "hidden")
	case (p == "hw-notes/hide" || p == "hw-notes/unhide") && m == "POST":
		a.apiHWNotes(w, r, strings.TrimPrefix(p, "hw-notes/"))
	case p == "approve" && m == "POST":
		// «✅ ОК»: принять и одобрить только эту сработку (alerts.go)
		var req struct {
			ID string `json:"id"`
		}
		readJSON(r, &req)
		if req.ID == "" {
			writeErr(w, 400, "не указана тревога")
			return
		}
		a.Approve(req.ID)
		writeJSON(w, map[string]bool{"ok": true})
	case p == "alerts/delete" && m == "POST":
		// «🗑 Удалить»: убрать тревогу из журнала (чистка старых ошибок)
		var req struct {
			ID string `json:"id"`
		}
		readJSON(r, &req)
		if req.ID == "" {
			writeErr(w, 400, "не указана тревога")
			return
		}
		a.DeleteAlert(req.ID)
		writeJSON(w, map[string]bool{"ok": true})
	case p == "calls/close" && m == "POST":
		// «✅ Выполнено» в заявке «позвать администратора» (calls.go)
		var req struct {
			ID string `json:"id"`
		}
		readJSON(r, &req)
		if req.ID == "" {
			writeErr(w, 400, "не указана заявка")
			return
		}
		if !a.CloseCall(req.ID) {
			writeErr(w, 404, "активная заявка не найдена")
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	case p == "backupjobs" && m == "GET":
		a.apiBackupJobs(w, r)
	case p == "backupjobs/reconcile" && m == "POST":
		// «🔄 Сверить задания»: закрыть тревоги заданий Vinchin, которых
		// больше нет в консоли, и переспросить консоль сейчас (backups.go)
		a.apiBackupReconcile(w, r)
	case p == "backupjobs/ignore" && m == "POST":
		a.apiBackupIgnore(w, r)
	case p == "events" && m == "GET":
		a.apiEvents(w, r)
	case p == "settings" && m == "GET":
		s := a.settingsJSON()
		if role := r.Header.Get("X-NM-Role"); role != "" { // another administrator's workstation
			s.GUIToken, s.MailPass, s.RustDeskPassword, s.AutoInstallPass = "", "", "", ""
			if role == "view" {
				s.TelegramToken, s.AgentKey, s.DataBackupPassword, s.HeartbeatURL, s.MailPass = "", "", "", "", ""
			}
		}
		writeJSON(w, s)
	case p == "settings" && m == "POST":
		a.apiSaveSettings(w, r)
	case p == "autoinstall" && (m == "GET" || m == "POST"):
		// Автоустановка агентов на новые компьютеры сети (autoinstall.go):
		// GET — состояние и попытки, POST — включение с логином и паролем
		a.apiAutoInstall(w, r)
	case p == "console-users" && (m == "GET" || m == "POST"):
		a.apiConsoleUsers(w, r)
	case p == "oncall" && (m == "GET" || m == "POST"):
		a.apiOnCall(w, r, seg)
	case len(seg) >= 2 && len(seg) <= 4 && seg[0] == "router":
		a.apiRouterCfg(w, r, seg)
	case len(seg) >= 2 && len(seg) <= 3 && seg[0] == "lan":
		a.apiLan(w, r, seg)
	case p == "agents/update-all" && m == "POST":
		a.apiUpdateAgents(w)
	case len(seg) == 2 && seg[0] == "agents" && m == "GET":
		a.apiGetAgent(w, seg[1])
	case len(seg) == 2 && seg[0] == "agents" && m == "DELETE":
		a.apiDeleteAgent(w, seg[1])
	case len(seg) == 5 && seg[0] == "agents" && seg[2] == "calls" && seg[4] == "shot" && m == "GET":
		// снимок экрана из заявки «позвать администратора» (calls.go)
		a.apiCallShot(w, seg[1], seg[3])
	case len(seg) == 3 && seg[0] == "agents" && seg[2] == "vm-off" && m == "POST":
		a.apiVMOff(w, r, seg[1])
	case len(seg) == 3 && seg[0] == "agents" && seg[2] == "assign" && m == "POST":
		a.apiAssignAgent(w, r, seg[1])
	case len(seg) == 3 && seg[0] == "agents" && seg[2] == "relay" && m == "POST":
		a.apiAgentRelay(w, r, seg[1])
	case len(seg) == 3 && seg[0] == "agents" && seg[2] == "disk-rule" && m == "POST":
		a.apiAgentDiskRule(w, r, seg[1])
	case len(seg) == 3 && seg[0] == "agents" && seg[2] == "kind" && m == "POST":
		a.apiAgentKind(w, r, seg[1])
	case len(seg) == 3 && seg[0] == "agents" && seg[2] == "checks" && m == "POST":
		a.apiAgentChecks(w, r, seg[1])
	case len(seg) == 3 && seg[0] == "agents" && seg[2] == "hw-resetpin" && m == "POST":
		a.apiHWResetPin(w, seg[1])
	case len(seg) == 3 && seg[0] == "agents" && seg[2] == "hw-poll" && m == "POST":
		a.apiHWPollNow(w, seg[1])
	case p == "update/check" && m == "POST":
		a.CheckUpdate()
		a.mu.RLock()
		u := a.update
		a.mu.RUnlock()
		writeJSON(w, u)
	case p == "update/install" && m == "POST":
		go a.InstallUpdate()
		writeJSON(w, map[string]bool{"ok": true})
	case p == "test/sound" && m == "POST":
		var req struct {
			Kind string `json:"kind"`
		}
		readJSON(r, &req)
		switch req.Kind {
		case "warning":
			winapi.PlayWav(soundWarning)
		case "recovery":
			winapi.PlayWav(soundRecovery)
		case "call":
			winapi.PlayWav(soundCall) // сигнал заявки «позвать администратора» (1.0.65)
		default:
			winapi.PlayWav(soundAlarm)
		}
		writeJSON(w, map[string]bool{"ok": true})
	case p == "test/notify" && m == "POST":
		if a.tray != nil {
			a.tray.Notify("Проверка уведомлений", "Так будет выглядеть сообщение о сбое", winapi.NotifyError)
		}
		writeJSON(w, map[string]bool{"ok": true})
	case p == "test/telegram" && m == "POST":
		if err := a.testTelegram(); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	case p == "test/mail" && m == "POST":
		a.apiMailTest(w, r)
	case p == "test/webhook" && m == "POST":
		a.apiWebhookTest(w, r)
	case p == "ideco/check" && m == "POST":
		a.apiIdecoCheck(w, r)
	case p == "incidents" && m == "GET":
		a.apiIncidents(w, r)
	case len(seg) == 3 && seg[0] == "incidents" && seg[2] == "comment" && m == "POST":
		var req struct {
			Text string `json:"text"`
		}
		readJSON(r, &req)
		if !a.AddComment(seg[1], req.Text, "ui") {
			writeErr(w, 400, "инцидент не найден или пустой комментарий")
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	case p == "history" && m == "GET":
		a.apiHistory(w, r)
	case p == "traffic/chart/report" && m == "GET":
		// интерактивный отчёт журнала трафика для детального анализа (1.0.167)
		a.apiTrafficChartReport(w, r)
	case p == "traffic/chart" && m == "GET":
		// отдельный журнал трафика для графика за день/неделю (1.0.166)
		a.apiTrafficChart(w, r)
	case len(seg) == 2 && seg[0] == "traffic" && m == "GET":
		a.apiTraffic(w, r, seg)
	case p == "geo" && m == "GET":
		a.apiGeo(w, r)
	case p == "reputation" && m == "GET":
		// ⚠ репутация внешнего адреса: AlienVault OTX (rept.go)
		a.apiReputation(w, r)
	case p == "isp" && m == "GET":
		a.apiISP(w, r)
	case p == "isp/report" && m == "GET":
		a.apiISPReport(w, r)
	case len(seg) == 2 && seg[0] == "approve" && m == "GET":
		a.apiApproveState(w, seg[1]) // окно «Подтвердите на телефоне» (phoneapprove.go)
	case p == "security/guitoken" && m == "POST":
		a.apiGUIToken(w, r)
	case p == "security/totp" && (m == "GET" || m == "POST"):
		a.apiTotp(w, r, m)
	case p == "security" && m == "GET":
		a.apiSecurity(w)
	// интерактивный отчёт по угрозам и презентация для потенциальных клиентов (1.0.305)
	case p == "security/report" && m == "GET":
		a.apiSecReport(w, r)
	// контроль уязвимостей: роли серверов и их защита (1.0.306)
	case p == "security/vulns" && m == "GET":
		a.apiVulnsReport(w, r)
	case p == "security/vulns.json" && m == "GET":
		a.apiVulnsJSON(w, r)
	// контроль локальной сети (netguard.go, 1.0.309)
	case p == "security/netguard" && m == "GET":
		a.apiNetGuardReport(w, r)
	case p == "security/netguard.json" && m == "GET":
		a.apiNetGuardJSON(w, r)
	case p == "security/netguard/cfg" && m == "POST":
		a.apiNetGuardCfg(w, r)
	case p == "security/netguard/scan" && m == "POST":
		a.apiNetGuardScan(w, r)
	case p == "security/netguard/query" && m == "POST":
		a.apiNetGuardQuery(w, r)
	case p == "presentation" && m == "GET":
		a.apiPresentation(w, r)
	case p == "security/blacklist" && m == "GET":
		a.apiBlacklist(w, r, "")
	case (p == "security/blacklist.rsc" || p == "security/blacklist.txt" || p == "security/blacklist.zip") && m == "GET":
		a.apiBlacklist(w, r, strings.TrimPrefix(p, "security/blacklist."))
	case seg[0] == "security" && len(seg) >= 2 && len(seg) <= 3 && seg[1] == "filters":
		a.apiSecFilters(w, r, seg)
	case seg[0] == "security" && len(seg) >= 2 && len(seg) <= 3 && seg[1] == "scripts":
		a.apiSecScripts(w, r, seg)
	case seg[0] == "security" && len(seg) >= 2 && len(seg) <= 3 && seg[1] == "users":
		if len(seg) == 3 && seg[2] == "report" {
			a.apiSecurityUsersReport(w, r)
		} else {
			a.apiSecurityUsers(w, r)
		}
	case len(seg) == 3 && seg[0] == "agents" && seg[2] == "seclog" && (m == "GET" || m == "POST"):
		a.apiAgentSecLog(w, r, seg[1])
	case len(seg) == 3 && seg[0] == "agents" && seg[2] == "seclog-days" && m == "POST":
		a.apiAgentSecLogDays(w, r, seg[1])
	case p == "security/blacklist/exclude" && m == "POST":
		a.apiBlacklistExclude(w, r)
	case p == "forecasts" && m == "GET":
		a.apiForecasts(w)
	case p == "winupdates" && m == "GET":
		a.apiWinUpdates(w, r)
	case p == "winupdates/install" && m == "POST":
		a.apiWinUpdatesInstall(w, r)
	case p == "software" && m == "GET":
		a.apiSoftware(w, r)
	case p == "software.csv" && m == "GET":
		a.apiSoftwareCSV(w, r)
	case p == "modernize" && m == "GET":
		a.apiModernize(w, r)
	case p == "modernize/report" && m == "GET":
		a.apiModernizeReport(w, r)
	// аналитика «Отчётов» (1.0.279): рейтинг организаций и проблем, выписка
	// оборудования, письма о температуре в серверной (analytics*.go)
	case p == "analytics/rating" && m == "GET":
		a.apiRating(w, r)
	case p == "analytics/report" && m == "GET":
		a.apiRatingReport(w, r)
	case p == "analytics/equipment" && m == "GET":
		a.apiEquipment(w, r)
	case p == "analytics/equipment/report" && m == "GET":
		a.apiEquipmentReport(w, r)
	case p == "analytics/room" && m == "GET":
		a.apiRoomClients(w, r)
	case p == "analytics/room/letter" && m == "GET":
		a.apiRoomLetter(w, r)
	case p == "report" && m == "GET":
		a.apiMonthlyReport(w, r)
	case len(seg) == 2 && seg[0] == "actiontarget" && m == "GET":
		a.apiActionTarget(w, r, seg[1])
	case p == "action" && m == "POST":
		a.apiAction(w, r)
	case len(seg) == 3 && seg[0] == "agents" && seg[2] == "command" && m == "POST":
		a.apiAgentCommand(w, r, seg[1])
	case len(seg) == 3 && seg[0] == "agents" && seg[2] == "ai-report" && m == "POST":
		a.apiAgentAIReport(w, r, seg[1])
	case len(seg) == 3 && seg[0] == "agents" && seg[2] == "ai-esxi" && m == "POST":
		a.apiAgentAIEsxi(w, r, seg[1])
	case len(seg) == 3 && seg[0] == "agents" && seg[2] == "ai-hv" && m == "POST":
		a.apiAgentAIHV(w, r, seg[1])
	case len(seg) == 3 && seg[0] == "agents" && seg[2] == "ai-journal" && m == "POST":
		a.apiAgentAIJournal(w, r, seg[1])
	case len(seg) == 3 && seg[0] == "agents" && seg[2] == "vm-journal" && m == "GET":
		a.apiVMJournal(w, r, seg[1])
	case seg[0] == "backups":
		a.apiBackups(w, r, strings.Join(seg[1:], "/"))
	case seg[0] == "deadlines":
		a.apiDeadlines(w, r, seg)
	case p == "inventory" && m == "GET":
		a.apiInventory(w, r)
	case p == "inventory.csv" && m == "GET":
		a.apiInventoryCSV(w, r)
	case p == "inventory/report" && m == "GET":
		a.apiInventoryReport(w, r)
	case p == "inventory/email" && m == "POST":
		a.apiInventoryEmail(w, r)
	case seg[0] == "works":
		a.apiWorks(w, r, seg)
	case seg[0] == "recurring":
		a.apiRecurring(w, r, seg)
	case p == "portscan" && (m == "GET" || m == "POST"):
		a.apiPortScan(w, r)
	case p == "mailscan" && (m == "GET" || m == "POST"):
		a.apiMailScan(w, r)
	case p == "mailscan/delist" && (m == "GET" || m == "POST"):
		a.apiMailDelist(w, r) // письмо о выводе из чёрного списка (maildelist.go, 1.0.284)
	case p == "audit/reveal" && m == "POST":
		a.apiRevealAudit(w, r)
	case seg[0] == "rules":
		a.apiRules(w, r, seg)
	case p == "deadlines.ics" && m == "GET":
		a.apiDeadlinesICS(w, r)
	case p == "expiry/check" && m == "POST":
		go a.runExpiryChecks(true)
		writeJSON(w, map[string]bool{"ok": true})
	case p == "snmp/test" && m == "POST":
		a.apiSNMPTest(w, r)
	case p == "zabbix/test" && m == "POST":
		a.apiZabbixTest(w, r)
	case p == "hw/test" && m == "POST":
		a.apiHWTest(w, r)
	case p == "export" && m == "GET":
		a.mu.RLock()
		es := a.data.Settings
		machineSettings(&es, Settings{GUIPort: es.GUIPort})
		b, _ := json.MarshalIndent(dataFile{Version: dataVersion, Settings: es, Clients: a.data.Clients}, "", "  ")
		a.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="netmonitor-backup-`+time.Now().Format("2006-01-02")+`.json"`)
		w.Write(b)
	case p == "import" && m == "POST":
		a.apiImport(w, r)
	case p == "firewall" && m == "POST":
		a.apiFirewall(w)
	case p == "opendata" && m == "POST":
		winapi.OpenURL(a.dir)
		writeJSON(w, map[string]bool{"ok": true})
	case p == "quit" && m == "POST":
		writeJSON(w, map[string]bool{"ok": true})
		go func() { time.Sleep(300 * time.Millisecond); a.Quit() }()
	default:
		writeErr(w, 404, "not found")
	}
}

// ---------------------------------------------------------------- state

type hostView struct {
	*Host
	Status *HostStatus `json:"status"`
}

// hostRes — ресурсы гипервизора для страницы «VM» (1.0.299): ЦП и память
// хоста сейчас (%), установлено и занято (ГБ), выдано работающим ВМ.
type hostRes struct {
	CPU       float64 `json:"cpu"`              // % (ESXi — от запаса хоста, Hyper-V — загрузка ЦП сервера)
	CPUThr    int     `json:"thr,omitempty"`    // логических процессоров (потоков)
	VCPU      int     `json:"vcpu,omitempty"`   // vCPU работающих ВМ
	Mem       float64 `json:"mem"`              // % занято
	MemGB     float64 `json:"memGB,omitempty"`  // установлено, ГБ
	UsedGB    float64 `json:"usedGB,omitempty"` // занято, ГБ
	VMMemGB   float64 `json:"vmGB,omitempty"`   // выдано работающим ВМ, ГБ
	MultiHost bool    `json:"multi,omitempty"`  // vCenter: сумма по хостам
}

// vmRow — строка ВМ гипервизора для страницы «VM» (1.0.190): компактный
// срез последнего отчёта — имена, питание, потребление, давление памяти.
type vmRow struct {
	Name  string  `json:"n"`
	Power string  `json:"p,omitempty"` // on | susp | off
	CPU   float64 `json:"c,omitempty"` // % (ESXi — от запаса хоста, Hyper-V — от vCPU ВМ)
	MemGB float64 `json:"m,omitempty"` // назначено ОЗУ, ГБ
	// Память ВМ на хосте (1.0.299) — как CPU: HostMem — % установленной
	// памяти хоста, HostMemGB — сколько это ГБ. ESXi — занято ВМ на хосте
	// (hostMemoryUsage), Hyper-V — выделено ВМ (MemAssign) от ОЗУ хоста.
	HostMem     float64 `json:"hm,omitempty"`
	HostMemGB   float64 `json:"hg,omitempty"`
	BalloonMB   int     `json:"bal,omitempty"`
	SwapMB      int     `json:"sw,omitempty"`
	Snaps       int     `json:"sn,omitempty"`
	Consolidate bool    `json:"cons,omitempty"`
	MemStatus   string  `json:"ms,omitempty"` // давление динамической памяти Hyper-V
	GuestOS     string  `json:"g,omitempty"`  // гостевая ОС (Hyper-V, из KVP)
	IP          string  `json:"ip,omitempty"` // адрес гостя (1.0.303)
}

type agentSummary struct {
	ID         string    `json:"id"`
	Hostname   string    `json:"hostname"`
	ClientID   string    `json:"clientId"`
	RemoteAddr string    `json:"remoteAddr"`
	LastSeen   time.Time `json:"lastSeen"`
	Online     bool      `json:"online"`
	Version    string    `json:"version"`
	Light      bool      `json:"light,omitempty"` // лёгкая версия агента (1.0.293)
	OS         string    `json:"os"`
	CPU        float64   `json:"cpu"`
	Mem        float64   `json:"mem"`
	DiskMinPct float64   `json:"diskMinPct"`
	DiskMin    string    `json:"diskMin"`
	Uptime     int64     `json:"uptime"`
	Problems   int       `json:"problems"`
	Reboot     bool      `json:"pendingReboot"`
	Source     string    `json:"source,omitempty"` // "zabbix" = data of a Zabbix agent
	// CommandsEnabled: remote commands allowed (TLS agent, enabled in
	// settings) — the fix buttons in alerts («🔑 Включить NLA») depend on it.
	CommandsEnabled bool `json:"commandsEnabled,omitempty"`
	// HostID is the monitored host of the client that is this same computer
	// (agentHostLocked): the radar draws them as one node.
	HostID string `json:"hostId,omitempty"`
	// Hyper-V host: virtual machines, running
	VMs   int `json:"vms,omitempty"`
	VMsUp int `json:"vmsUp,omitempty"`
	// Partial: only the quick first report so far (agent 1.0.17+): the full
	// data (OS, disks' health, services…) arrives within a few minutes
	Partial bool `json:"partial,omitempty"`
	// Dup: two different computers reported under this record in the last
	// hour (agentid.go)
	Dup bool `json:"dup,omitempty"`
	// Namesake: the address of another computer with the same name attached
	// to the same client — usually a server of another client attached here
	Namesake string `json:"namesake,omitempty"`
	// LogonUsers: the distinct users of the last two weeks from the logon
	// history (1.0.48) — the Ctrl+K search finds the computer by them too.
	LogonUsers []string `json:"logonUsers,omitempty"`
	// HWState: the worst RAID status of a hardware record; RunsOn: the
	// server a VM with this agent runs on (hardware.go)
	HWState string  `json:"hwState,omitempty"`
	HWText  string  `json:"hwText,omitempty"`
	RunsOn  *VMHost `json:"runsOn,omitempty"`
	// ChecksTodo: a new agent (first seen within 3 days) whose checks have
	// not been chosen yet — the list shows «выберите, что мониторить».
	ChecksTodo bool `json:"checksTodo,omitempty"`
	// Parent: the main agent this record is shown under in the agent lists
	// (groupAgentsLocked): a Zabbix / hardware record goes under the agent
	// that polls it (ParentVia) or else under the client's main server.
	Parent    string `json:"parent,omitempty"`
	ParentVia bool   `json:"parentVia,omitempty"`
	// RelayPort / Relay: a main agent and its listener; ViaRelay: the main
	// agent this one reports through (relay.go, 1.0.29).
	RelayPort int                `json:"relayPort,omitempty"`
	Relay     *report.RelayState `json:"relay,omitempty"`
	ViaRelay  string             `json:"viaRelay,omitempty"`
	RelayIP   string             `json:"relayIp,omitempty"` // the LAN address the agents behind it use
	RelayIPs  []string           `json:"relayIps,omitempty"`
	RelayNets []relayNetHint     `json:"relayNets,omitempty"` // «Public» networks: the computers cannot connect (relay.go)
	// RelayGlobal: the main agent uses the common key — the agents behind it
	// are installed with the common key too (1.0.30)
	RelayGlobal bool `json:"relayGlobal,omitempty"`
	// ConsoleSync / ConsoleLogins: the logins of the local console on a main
	// agent (consoleusers.go): ok, wait, old, notls; how many accounts it must keep
	ConsoleSync   string `json:"consoleSync,omitempty"`
	ConsoleLogins int    `json:"consoleLogins,omitempty"`
	// PC: a workstation (pcrole.go) — offline is normal, shown grey; Kind:
	// chosen by hand ("" auto); OffDays / Stale: silent for days, longer
	// than Settings.PCStaleDays
	PC      bool   `json:"pc,omitempty"`
	Kind    string `json:"kind,omitempty"`
	OffDays int    `json:"offDays,omitempty"`
	Stale   bool   `json:"stale,omitempty"`
	// HV / Esxi: this agent is a hypervisor host (Hyper-V role / the ESXi
	// hardware record, 1.0.186) — the agent lists show hypervisors first.
	HV   bool `json:"hv,omitempty"`
	Esxi bool `json:"esxi,omitempty"`
	// VMList: строки ВМ этого гипервизора для страницы «VM» (1.0.190) —
	// чтобы вкладка не запрашивала каждого агента отдельно.
	VMList []vmRow `json:"vmList,omitempty"`
	// HostRes: процессор и память самого хоста для страницы «VM» (1.0.299):
	// загрузка сейчас и сколько выдано работающим ВМ.
	HostRes *hostRes `json:"hostRes,omitempty"`
	// PollErr: последняя ошибка опроса оборудования (hardware.go) — на
	// странице «VM» и в диагностике журнала видно, почему данные не идут.
	PollErr string `json:"pollErr,omitempty"`
	// Users: who is logged on to the computer now (agents 1.0.47+): the
	// active sessions first, a disconnected one marked « (отключён)»
	Users []string `json:"users,omitempty"`
	// RustDeskID / AnyDeskID: the remote access IDs of the computer
	// (agents 1.0.90) — the «Позвать администратора» card dials them with
	// one click (rustdesk://, anydesk://).
	RustDeskID string `json:"rustdeskId,omitempty"`
	AnyDeskID  string `json:"anydeskId,omitempty"`
}

// groupAgentsLocked sets Parent of the records that are not Zentrix CSL Agents
// (Zabbix / hardware): the agent that polls them (Via), or else the agent
// running as a VM on that hardware, or else the main agent of the client —
// the one with most records polled through it, then online, then by name.
// Real agents always stay on the top level.
func (a *App) groupAgentsLocked(list []agentSummary) {
	recs := map[string]*AgentRec{}
	for _, r := range a.agents {
		recs[r.ID] = r
	}
	byName := map[string]string{} // clientID|lower(hostname) -> agent ID (real agents)
	viaN := map[string]int{}
	for _, v := range list {
		if v.Source == "" {
			byName[v.ClientID+"|"+strings.ToLower(v.Hostname)] = v.ID
		}
	}
	via := func(v agentSummary) string {
		if r := recs[v.ID]; r != nil && r.Via != "" {
			return byName[v.ClientID+"|"+strings.ToLower(r.Via)]
		}
		return ""
	}
	for _, v := range list {
		if v.Source != "" {
			if p := via(v); p != "" {
				viaN[p]++
			}
		}
	}
	main := map[string]*agentSummary{} // clientID -> main agent
	for i := range list {
		v := &list[i]
		if v.Source != "" || v.ClientID == "" {
			continue
		}
		if v.ViaRelay != "" {
			continue // behind a main agent: never the main one itself
		}
		m := main[v.ClientID]
		if m == nil || v.RelayPort > 0 && m.RelayPort == 0 || (v.RelayPort > 0) == (m.RelayPort > 0) && (viaN[v.ID] > viaN[m.ID] || viaN[v.ID] == viaN[m.ID] && (v.Online && !m.Online || v.Online == m.Online && v.Hostname < m.Hostname)) {
			main[v.ClientID] = v
		}
	}
	vmOn := map[string]string{} // hardware record -> the agent running as its VM
	for _, v := range list {
		if v.Source == "" && v.RunsOn != nil && vmOn[v.RunsOn.AgentID] == "" {
			vmOn[v.RunsOn.AgentID] = v.ID
		}
	}
	for i := range list {
		v := &list[i]
		if v.Source == "" {
			if v.ViaRelay != "" && v.ViaRelay != v.ID {
				v.Parent, v.ParentVia = v.ViaRelay, true // reports through the main agent
			}
			continue
		}
		if p := via(*v); p != "" {
			v.Parent, v.ParentVia = p, true
		} else if p := vmOn[v.ID]; p != "" {
			v.Parent = p
		} else if m := main[v.ClientID]; m != nil {
			v.Parent = m.ID
		}
	}
	// the lists show one level: a record under an agent that is itself
	// behind a main agent goes under the main agent
	idx := map[string]int{}
	for i, v := range list {
		idx[v.ID] = i
	}
	for i := range list {
		if j, ok := idx[list[i].Parent]; ok && list[j].Parent != "" && list[j].Parent != list[i].ID {
			list[i].Parent = list[j].Parent
		}
	}
}

type clientView struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Address   string     `json:"address"`
	Priority  string     `json:"priority"`
	Tags      string     `json:"tags"`
	Paused    bool       `json:"paused"`
	PausedTil time.Time  `json:"pausedUntil"`
	Phone     string     `json:"phone"`
	Hosts     []hostView `json:"hosts"`
	State     string     `json:"state"`
	Maint     string     `json:"maint,omitempty"` // active maintenance window
	// Instructions: «Что делать при сбое» of the client, shown in alerts (1.0.43)
	Instructions string `json:"instructions,omitempty"`
	// стороны документов, которые панель собирает в браузере (1.0.287):
	// юр. лицо и договор клиента, исполнитель — с подстановкой по умолчанию
	LegalName string       `json:"legalName,omitempty"`
	Contract  string       `json:"contract,omitempty"`
	Provider  ProviderInfo `json:"provider"`
}

func (a *App) summarizeAgent(r *AgentRec, s Settings) agentSummary {
	v := agentSummary{ID: r.ID, Hostname: r.Hostname, ClientID: r.ClientID, RemoteAddr: r.RemoteAddr, LastSeen: r.LastSeen, Source: r.Source,
		Online: time.Since(r.LastSeen) < time.Duration(s.AgentOfflineMin)*time.Minute, DiskMinPct: 100}
	if rep := r.Report; rep != nil {
		v.Version, v.OS, v.CPU, v.Mem, v.Uptime, v.Reboot = rep.AgentVersion, rep.OS, rep.CPU, rep.MemPct, rep.UptimeSec, rep.PendingReboot
		v.VMs, v.VMsUp = vmSummary(rep.HyperV)
		v.HV = rep.HyperV != nil
		v.Light = r.isLight()
		v.PollErr = r.PollErr
		// строки ВМ для страницы «VM» (1.0.190): Hyper-V — из отчёта агента,
		// ESXi — из опроса оборудования (ЦП — % запаса хоста, как в журнале)
		if rep.HyperV != nil {
			for _, vm := range rep.HyperV.VMs {
				if vm.Name == "" {
					continue
				}
				p := "off"
				switch vm.State {
				case "Running":
					p = "on"
				case "Paused", "Suspended":
					p = "susp"
				}
				row := vmRow{Name: vm.Name, Power: p, CPU: vm.CPU,
					MemGB: float64(vm.MemAssign) / (1 << 30), MemStatus: vm.MemStatus, GuestOS: vm.GuestOS, IP: hvVMIP(vm)}
				if p == "on" && vm.MemAssign > 0 && rep.HyperV.MemTotal > 0 {
					row.HostMem, row.HostMemGB = float64(vm.MemAssign)*100/float64(rep.HyperV.MemTotal), row.MemGB
				}
				v.VMList = append(v.VMList, row)
				if len(v.VMList) >= 100 {
					break
				}
			}
			v.HostRes = hvHostRes(rep)
		} else if r.isHW() && rep.Hardware != nil && rep.Hardware.Source == "esxi" {
			reserve := rep.Hardware.CPUReserveMhz
			ips := a.vmIPsLocked(r)
			for _, vm := range rep.Hardware.VMs {
				if vm.Name == "" {
					continue
				}
				p := "off"
				switch vm.Power {
				case "poweredOn":
					p = "on"
				case "suspended":
					p = "susp"
				}
				row := vmRow{Name: vm.Name, Power: p, Snaps: len(vm.Snaps), Consolidate: vm.Consolidate, IP: ips[vm.Name]}
				if vm.CPUUsageMHz > 0 && reserve > 0 {
					row.CPU = float64(vm.CPUUsageMHz) * 100 / float64(reserve)
				}
				if vm.MemMB > 0 {
					row.MemGB = float64(vm.MemMB) / 1024
				}
				row.BalloonMB, row.SwapMB = vm.BalloonMB, vm.SwapMB
				if vm.HostMemMB > 0 && p != "off" {
					row.HostMemGB = float64(vm.HostMemMB) / 1024
					if ram := vm.HostRAMMB; ram > 0 {
						row.HostMem = float64(vm.HostMemMB) * 100 / float64(ram)
					} else if rep.Hardware.MemoryMB > 0 {
						row.HostMem = float64(vm.HostMemMB) * 100 / float64(rep.Hardware.MemoryMB)
					}
				}
				v.VMList = append(v.VMList, row)
				if len(v.VMList) >= 100 {
					break
				}
			}
			v.HostRes = esxiHostRes(rep.Hardware)
		}
		v.Partial = rep.Partial && v.Online // offline: the alert explains (only `check` arrived)
		v.Dup = !r.DupAt.IsZero() && time.Since(r.DupAt) < time.Hour
		if r.ClientID != "" && r.Source == "" {
			if ns := a.namesakeInLocked(r, r.ClientID); ns != nil {
				v.Namesake = firstNonEmpty(ns.RemoteAddr, "?")
			}
		}
		v.ChecksTodo = !r.ChecksSet && r.Source == "" && time.Since(r.FirstSeen) < 72*time.Hour
		v.Users = sessionUsers(rep.Sessions, v.Online)
		v.RustDeskID, v.AnyDeskID = rep.RustDeskID, rep.AnyDeskID
		for _, d := range rep.Disks {
			if d.FreePct < v.DiskMinPct {
				v.DiskMinPct, v.DiskMin = d.FreePct, d.Mount
			}
		}
	}
	for _, al := range a.alerts {
		if al.Active && !al.Approved && al.AgentID == r.ID {
			v.Problems++
		}
	}
	if h := a.agentHostLocked(r); h != nil {
		v.HostID = h.ID
	}
	if r.isHW() && r.Report != nil {
		v.HWState, v.HWText = hwWorst(r.Report.Hardware), hwStateText(r.Report.Hardware)
		v.Esxi = r.Report.Hardware != nil && r.Report.Hardware.Source == "esxi"
	}
	v.RunsOn = a.vmHostLocked(r)
	if r.Source == "" {
		v.LogonUsers = logonUsers(r.Logons, time.Now())
	}
	v.CommandsEnabled = r.Report != nil && r.Report.CommandsEnabled
	v.RelayPort, v.Relay = r.RelayPort, relayStateOf(r)
	v.RelayGlobal = r.RelayPort > 0 && r.ViaGlobalKey
	v.ConsoleSync, v.ConsoleLogins = a.consoleSyncLocked(r)
	v.PC, v.Kind = agentIsPC(r), r.Kind
	v.OffDays, v.Stale = pcStale(r, s, time.Now())
	if v.Relay != nil && r.Report != nil {
		v.RelayIPs = a.relayAddrsLocked(r) // the client's LAN first
		v.RelayIP = lanAddr(r.Report.IPs)
		if len(v.RelayIPs) > 0 {
			v.RelayIP = v.RelayIPs[0]
		}
		v.RelayNets = relayNetHints(v.Relay)
	}
	if r.RelayID != "" && a.agents[r.RelayID] != nil {
		v.ViaRelay = r.RelayID
	}
	return v
}

// hostKey normalizes a host address for comparison: no scheme, path, port.
func hostKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	return strings.Trim(s, "[]")
}

// agentHostLocked finds the monitored host of the agent's client that is
// the agent's own computer: one of its addresses (adapters, Radmin and other
// VPNs) or its name. A Zabbix record knows its host. Routers are never
// matched: an agent behind NAT reports from the router's address.
func (a *App) agentHostLocked(r *AgentRec) *Host {
	c := a.findClient(r.ClientID)
	if c == nil {
		return nil
	}
	if r.HostID != "" {
		for _, h := range c.Hosts {
			if h.ID == r.HostID {
				return h
			}
		}
	}
	own := map[string]bool{}
	if rep := r.Report; rep != nil {
		for _, ip := range rep.IPs {
			own[hostKey(ip)] = true
		}
		if rep.RadminIP != "" {
			own[hostKey(rep.RadminIP)] = true
		}
		for _, v := range rep.VPNs {
			own[hostKey(v.IP)] = true
		}
	}
	delete(own, "")
	name := strings.ToLower(strings.TrimSpace(r.Hostname))
	remote := hostKey(r.RemoteAddr)
	var byName, byRemote *Host
	for _, h := range c.Hosts {
		if h.Kind == "router" {
			continue
		}
		addrs := []string{hostKey(h.Address), hostKey(h.VPNIP), hostKey(h.RadminIP)}
		for _, ad := range addrs {
			if ad != "" && own[ad] {
				return h
			}
		}
		for _, ad := range addrs {
			if ad == "" {
				continue
			}
			if byName == nil && name != "" && (ad == name || strings.HasPrefix(ad, name+".")) {
				byName = h
			}
			if byRemote == nil && remote != "" && ad == remote && len(own) == 0 {
				byRemote = h // an older report without the address list
			}
		}
		if byName == nil && name != "" && strings.EqualFold(strings.TrimSpace(h.Name), name) {
			byName = h
		}
	}
	if byName != nil {
		return byName
	}
	return byRemote
}

func (a *App) stateJSON() interface{} { return a.stateJSONFor(false) }

// stateJSONFor: viewer — a workstation with the «view» role gets no keys and
// SNMP communities (security audit A-05: the global agent key let it pose as
// an agent and receive the device passwords of the probes).
func (a *App) stateJSONFor(viewer bool) interface{} {
	a.mu.RLock()
	defer a.mu.RUnlock()
	s := a.data.Settings
	now := time.Now()
	var clients []clientView
	for _, c := range a.sortedClients() {
		cv := clientView{ID: c.ID, Name: c.Name, Address: c.Address, Priority: c.Priority, Tags: c.Tags,
			Paused: c.IsPaused(now), PausedTil: c.PausedUntil, State: "ok", Instructions: trimRunes(c.Instructions, 1000),
			LegalName: c.LegalName, Contract: c.Contract, Provider: a.providerLocked(c),
			Hosts: []hostView{}} // [] not null for a client without hosts (agents only): the UI reads hosts.length
		if ok, desc := inWindows(c.Maintenance, now); ok {
			cv.Maint = desc
		}
		for _, ct := range c.Contacts {
			if ct.Phone != "" {
				cv.Phone = ct.Phone
				break
			}
		}
		for _, h := range c.Hosts {
			hc := *h
			hc.Password = ""
			if viewer {
				hc.SNMPCommunity = ""
			}
			st := a.status[h.ID]
			if st == nil {
				st = &HostStatus{State: "unknown"}
			}
			stc := *st
			cv.Hosts = append(cv.Hosts, hostView{&hc, &stc})
		}
		clients = append(clients, cv)
	}
	var agents []agentSummary
	for _, r := range a.agents {
		agents = append(agents, a.summarizeAgent(r, s))
	}
	sort.Slice(agents, func(i, j int) bool { return agents[i].Hostname < agents[j].Hostname })
	a.groupAgentsLocked(agents)
	var alerts []*Alert
	for i := len(a.alerts) - 1; i >= 0; i-- {
		if a.alerts[i].Approved {
			continue // одобрённые (✅ ОК) в списки и счётчики не попадают
		}
		if ownScriptNoise(a.alerts[i].Title) {
			continue // служебные скрипты панели: мусорные тревоги до 1.0.230 не показываем
		}
		if a.ownRustdeskAlert(a.alerts[i], now) {
			continue // автозагрузка RustDesk после установки командой панели — шум (1.0.232)
		}
		alerts = append(alerts, a.alerts[i])
	}
	return map[string]interface{}{
		"version":   version.Version,
		"commit":    version.Commit,
		"buildDate": version.BuildDate,
		"repo":      version.Repo,
		"time":      now,
		"clients":   clients,
		"provider":  a.providerLocked(nil), // исполнитель сводных документов (1.0.287)
		"agents":    agents,
		"alerts":    alerts,
		"vpn":       vpnState(),
		"update":    a.update,
		"soundOff":  a.soundOff,
		"dev":       a.opt.Dev,
		"agentInfo": a.agentInfoForLocked(viewer),
		"checkCats": checkCats,
		"quiet":     quietNow(s, now),
		"onCall":    a.onCallSummaryLocked(now),
		"heartbeat": a.heartbeat,
		"incidents": a.newIncidentCountLocked(),
		"incOpen":   a.openIncidentsCountLocked(),
		"deadlines": a.deadlinesDueLocked(now),
		"ai":        a.aiStateForLocked(viewer),
		"totpForce": s.NeedTotp && s.TotpSecret == "",
		"standby":   a.standbyCopyLocked(),
	}
}

// standbyCopyLocked: the state of the standby server (nil on a normal server).
func (a *App) standbyCopyLocked() *standbyInfo {
	if a.standby == nil {
		return nil
	}
	c := *a.standby
	return &c
}

func (a *App) agentInfoForLocked(viewer bool) map[string]interface{} {
	m := a.agentInfoLocked()
	if viewer {
		m["globalKey"] = ""
	}
	return m
}

func (a *App) agentInfoLocked() map[string]interface{} {
	s := a.data.Settings
	scheme := "http"
	if s.AgentTLS {
		scheme = "https"
	}
	var ips []string
	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, ad := range addrs {
			if ipn, ok := ad.(*net.IPNet); ok && ipn.IP.To4() != nil {
				ips = append(ips, ipn.IP.String()+" ("+ifc.Name+")")
			}
		}
	}
	addr := s.PublicAddress
	if addr == "" {
		// agents usually reach this PC through a VPN: prefer its address
		if v := vpn.Detect(); len(v) > 0 {
			addr = v[0].IP
			for _, ad := range v {
				if ad.Kind == "radmin" {
					addr = ad.IP
					break
				}
			}
		} else if len(ips) > 0 {
			addr = strings.SplitN(ips[0], " ", 2)[0]
		}
	}
	return map[string]interface{}{
		"listen":      s.AgentListen,
		"port":        s.AgentPort,
		"scheme":      scheme,
		"address":     addr,
		"url":         fmt.Sprintf("%s://%s:%d", scheme, addr, s.AgentPort),
		"fingerprint": a.certFP,
		"globalKey":   s.AgentKey,
		"localIPs":    ips,
		"downloadUrl": agentSetupURL(a.update.Latest),
		"kesExeUrl":   kesExeURL(a.update.Latest),
		"rejected":    a.rejectedListLocked(time.Now()),
		"setupName":   agentSetupName(a.update.Latest),
		// лёгкая версия агента — только мониторинг (1.0.293)
		"lightSetupName":   agentLightSetupName(a.update.Latest),
		"lightDownloadUrl": agentLightSetupURL(a.update.Latest),
		"addresses":        agentAddresses(s.PublicAddress, ips),
		// install-agent.sh релиза той же версии и его SHA-256 — команда
		// «Агент для Linux» проверяет скачанный скрипт этой суммой (1.0.197)
		"linuxScriptSha256": linuxScriptSHA256(),
	}
}

type agentAddr struct {
	IP    string `json:"ip"`
	Title string `json:"title"`
}

// agentAddresses: every address agents may use to reach this computer — the
// external one from the settings, VPN adapters, then the other adapters — so
// that the install command can use the one visible from the client's server
// (1.0.17; before, only the first VPN address was offered).
func agentAddresses(public string, ips []string) []agentAddr {
	var out []agentAddr
	seen := map[string]bool{}
	add := func(ip, title string) {
		if ip != "" && !seen[ip] {
			seen[ip] = true
			out = append(out, agentAddr{ip, title})
		}
	}
	add(public, "внешний адрес из настроек")
	for _, v := range vpn.Detect() {
		t := v.Title
		if v.Name != "" && v.Name != v.Title {
			t += " (" + v.Name + ")"
		}
		add(v.IP, "VPN: "+t)
	}
	for _, s := range ips {
		p := strings.SplitN(s, " ", 2)
		t := ""
		if len(p) == 2 {
			t = strings.Trim(p[1], "()")
		}
		add(p[0], t)
	}
	return out
}

// tlsErrLog receives the error log of the agent port. A Go client that
// rejects the certificate (an agent or a workstation with the pinned
// fingerprint of another Zentrix CSL — reinstalled, moved, the standby)
// closes the handshake with «bad certificate»; before 1.0.17 such an agent
// was invisible on the server.
type tlsErrLog struct{ a *App }

func (w tlsErrLog) Write(p []byte) (int, error) {
	s := string(p)
	i := strings.Index(s, "TLS handshake error from ")
	if i < 0 || !strings.Contains(s, "bad certificate") {
		return len(p), nil
	}
	rest := s[i+len("TLS handshake error from "):]
	if j := strings.Index(rest, ": "); j > 0 {
		rest = rest[:j]
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(rest))
	if err != nil {
		return len(p), nil
	}
	w.a.mu.Lock()
	w.a.noteRejectedLocked(host, "", "", rejectCert, time.Now())
	w.a.mu.Unlock()
	return len(p), nil
}

func (a *App) settingsJSON() Settings {
	s := a.Settings()
	s.RemoteToken, s.RemoteTokenEnc = "", ""
	s.RemoteUsers = nil  // managed on the "remote" endpoints
	s.ConsoleUsers = nil // /api/console-users, without the hashes
	s.FailoverKey = ""
	// TotpSecret — Google Authenticator: секрет не покидает сервер.
	s.TotpSecret = ""
	s.Push = PushSettings{} // ключи VAPID/CA и подписки — только /api/push (без секретов)
	hideSecretEnc(&s)
	return s
}

// ---------------------------------------------------------------- client API

func (a *App) apiGetClient(w http.ResponseWriter, id string, hideSecrets bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	c := a.findClient(id)
	if c == nil {
		writeErr(w, 404, "клиент не найден")
		return
	}
	if hideSecrets { // workstation with the "view" role: no passwords
		cc := *c
		cc.Secrets, cc.SecretsEnc, cc.Hosts, cc.AgentKey = "", "", nil, ""
		for _, h := range c.Hosts {
			hc := *h
			hc.Password, hc.PasswordEnc, hc.SNMPCommunity = "", "", ""
			cc.Hosts = append(cc.Hosts, &hc)
		}
		c = &cc
	}
	var hosts []hostView
	for _, h := range c.Hosts {
		st := a.status[h.ID]
		if st == nil {
			st = &HostStatus{State: "unknown"}
		}
		stc := *st
		hosts = append(hosts, hostView{h, &stc})
	}
	var agents []agentSummary
	for _, r := range a.agents {
		if r.ClientID == id {
			agents = append(agents, a.summarizeAgent(r, a.data.Settings))
		}
	}
	// карта a.agents отдаёт записи в случайном порядке — без сортировки
	// таблица «Серверы с агентом» на странице клиента прыгала при каждом
	// обновлении (stateLocked сортирует, а здесь сортировки не было)
	sort.Slice(agents, func(i, j int) bool { return agents[i].Hostname < agents[j].Hostname })
	a.groupAgentsLocked(agents)
	var events []LogEvent
	for i := len(a.events) - 1; i >= 0 && len(events) < 200; i-- {
		if a.events[i].ClientID == id {
			if ownScriptNoise(a.events[i].Title) {
				continue // служебные скрипты панели: мусорные тревоги до 1.0.230 не показываем
			}
			events = append(events, a.events[i])
		}
	}
	var incidents []incidentView
	for i := len(a.incidents) - 1; i >= 0 && len(incidents) < 100; i-- {
		in := a.incidents[i]
		if in.ClientID == id && (in.Closed != "silent" || len(in.Comments) > 0) {
			incidents = append(incidents, incidentView{Incident: in, Duration: in.Duration(time.Now()).Seconds(), Active: in.End == nil})
		}
	}
	var maint []string
	for _, mw := range c.Maintenance {
		maint = append(maint, describeWindow(mw))
	}
	active, desc := inWindows(c.Maintenance, time.Now())
	if !active {
		desc = ""
	}
	writeJSON(w, map[string]interface{}{"client": c, "hosts": hosts, "agents": agents, "events": events,
		"incidents": incidents, "expiry": a.clientExpiryLocked(id),
		"deadlines": a.calendarLocked(id, time.Now()), "maintenance": maint, "maintActive": desc,
		"extscan": a.extScans[id], "mailscan": a.mailScans[id]})
}

// validateParents clears invalid or cyclic dependencies.
func validateParents(c *Client) {
	ids := map[string]*Host{}
	for _, h := range c.Hosts {
		ids[h.ID] = h
	}
	for _, h := range c.Hosts {
		if h.ParentID == h.ID || ids[h.ParentID] == nil {
			h.ParentID = ""
		}
	}
	for _, h := range c.Hosts {
		seen := map[string]bool{h.ID: true}
		cur := h.ParentID
		for cur != "" {
			if seen[cur] {
				h.ParentID = "" // cycle
				break
			}
			seen[cur] = true
			cur = ids[cur].ParentID
		}
	}
}

func cleanBackupRules(in []BackupRule) []BackupRule {
	var out []BackupRule
	for _, b := range in {
		b.Name, b.Path, b.Mask = strings.TrimSpace(b.Name), strings.TrimSpace(b.Path), strings.TrimSpace(b.Mask)
		b.Kind = strings.ToLower(strings.TrimSpace(b.Kind))
		b.Agent, b.AgentID = strings.TrimSpace(b.Agent), strings.TrimSpace(b.AgentID)
		if b.Path == "" {
			continue
		}
		if b.MaxAgeHours <= 0 {
			b.MaxAgeHours = 26
		}
		if b.MinMB < 0 {
			b.MinMB = 0
		}
		out = append(out, b)
	}
	return out
}

func (a *App) apiSNMPTest(w http.ResponseWriter, r *http.Request) {
	var h Host
	if err := readJSON(r, &h); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if h.ID != "" && h.SNMPCommunity == "" {
		a.mu.RLock()
		if _, old := a.findHostLocked(h.ID); old != nil {
			h.SNMPCommunity = old.SNMPCommunity
		}
		a.mu.RUnlock()
	}
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	if h.Kind == "ups" || h.Kind == "printer" {
		if h.Conn == "agent" {
			writeErr(w, 400, "устройство в локальной сети клиента опрашивает агент: сохраните карточку — данные появятся через минуту (если SNMP не отвечает, причина будет в карточке узла)")
			return
		}
		u, p, err := devmon.Collect(ctx, h.Kind, snmpAddr(&h), devCommunity(&h))
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		writeJSON(w, map[string]interface{}{"ups": u, "printer": p})
		return
	}
	st := pollSNMP(ctx, &h, nil)
	if st.Error != "" {
		writeErr(w, 400, st.Error)
		return
	}
	writeJSON(w, st)
}

func cleanHost(h *Host) {
	h.Name = strings.TrimSpace(h.Name)
	h.Address = strings.TrimSpace(h.Address)
	h.VPNIP = strings.TrimSpace(h.VPNIP)
	h.VPNAdapter = strings.TrimSpace(h.VPNAdapter)
	h.VPNNetwork = strings.TrimSpace(h.VPNNetwork)
	h.RadminIP = strings.TrimSpace(h.RadminIP)
	migrateHost(h)
	h.Agent = strings.TrimSpace(h.Agent)
	if h.Conn == "direct" || h.Conn == "agent" {
		h.VPN, h.VPNAdapter = "", ""
	}
	if h.Conn != "agent" {
		h.Agent = ""
	}
	if h.Kind == "" {
		h.Kind = "server"
	}
	if h.Name == "" {
		h.Name = kindName(h.Kind)
	}
	if h.Interval != 0 && h.Interval < 5 {
		h.Interval = 5
	}
	h.Login = strings.TrimSpace(h.Login)
	h.CfgCmd = strings.TrimSpace(h.CfgCmd)
	switch h.CfgType {
	case "mikrotik", "keenetic", "cmd":
	default:
		h.CfgType = "mikrotik"
	}
	if h.CfgPort < 0 || h.CfgPort > 65535 || h.CfgPort == 22 {
		h.CfgPort = 0
	}
	if h.TempMax < 0 || h.TempMax > 120 || h.TempMax == defaultTempMax {
		h.TempMax = 0
	}
	if !h.Cfg {
		h.CfgType, h.CfgPort, h.CfgCmd, h.TempMax = "", 0, "", 0
	}
	h.ZabbixAddr = strings.TrimSpace(h.ZabbixAddr)
	if h.ZabbixPort < 0 || h.ZabbixPort > 65535 || h.ZabbixPort == 10050 {
		h.ZabbixPort = 0
	}
	if !h.Zabbix {
		h.ZabbixPort, h.ZabbixAddr = 0, ""
	}
	h.HWAddr = strings.TrimSpace(h.HWAddr)
	switch h.HWKind {
	case "esxi", "redfish", "ssh":
	default:
		h.HWKind = ""
	}
	if h.HW && h.HWKind == "" {
		h.HWKind = hwKind(h)
	}
	if h.HWPort < 0 || h.HWPort > 65535 {
		h.HWPort = 0
	}
	if h.HWPort == 443 && h.HWKind != "ssh" || h.HWPort == 22 && h.HWKind == "ssh" {
		h.HWPort = 0
	}
	if h.HWEvery < 0 || h.HWEvery > 1440 {
		h.HWEvery = 0
	}
	if h.HWEvery != 0 && h.HWEvery < 2 {
		h.HWEvery = 2
	}
	if !h.HW {
		h.HWKind, h.HWAddr, h.HWPort, h.HWEvery = "", "", 0, 0
	}
}

func (a *App) apiSaveClient(w http.ResponseWriter, r *http.Request) {
	var c Client
	if err := readJSON(r, &c); err != nil {
		writeErr(w, 400, "неверные данные: "+err.Error())
		return
	}
	c.Name = strings.TrimSpace(c.Name)
	if c.Name == "" {
		writeErr(w, 400, "укажите название клиента")
		return
	}
	c.Maintenance = cleanWindows(c.Maintenance)
	c.Backups = cleanBackupRules(c.Backups)
	c.CertHosts = strings.Join(splitList(c.CertHosts), ", ")
	c.Domains = strings.Join(splitList(c.Domains), ", ")
	c.ChecksOff = cleanChecks(c.ChecksOff)
	c.SWBanned, c.SWAllowed = cleanSWList(c.SWBanned), cleanSWList(c.SWAllowed)
	if c.Provider != nil {
		c.Provider.clean()
		if *c.Provider == (ProviderInfo{}) {
			c.Provider = nil
		}
	}
	for _, h := range c.Hosts {
		cleanHost(h)
		if h.ID == "" {
			h.ID = newID()
		}
		switch h.Conn {
		case "direct":
			if h.Address == "" {
				writeErr(w, 400, "узел «"+h.Name+"»: укажите IP-адрес или имя")
				return
			}
		case "agent":
			if h.Address == "" {
				writeErr(w, 400, "узел «"+h.Name+"»: укажите IP-адрес устройства в локальной сети клиента")
				return
			}
			if devKind(h) == "" {
				h.SNMP = false // a router: Zentrix CSL cannot reach it directly; UPSes / printers are polled by the agent
			}
			h.Cfg = false
		case "vpn", "auto":
			if h.VPN == "other" && h.VPNAdapter == "" {
				writeErr(w, 400, "узел «"+h.Name+"»: укажите имя VPN-адаптера")
				return
			}
			if h.Conn == "vpn" && h.VPNIP == "" {
				writeErr(w, 400, "узел «"+h.Name+"»: укажите IP узла в сети "+vpn.Title(h.VPN))
				return
			}
			if h.Address == "" && h.VPNIP == "" {
				writeErr(w, 400, "узел «"+h.Name+"»: укажите белый IP и/или IP в сети VPN")
				return
			}
		}
		if h.Cfg && h.Login == "" {
			writeErr(w, 400, "узел «"+h.Name+"»: для резервных копий конфигурации укажите логин и пароль SSH")
			return
		}
		if h.HW && h.Login == "" {
			writeErr(w, 400, "узел «"+h.Name+"»: для опроса оборудования (RAID) укажите логин и пароль пользователя только для чтения")
			return
		}
		if h.Cfg && h.CfgType == "cmd" && h.CfgCmd == "" {
			writeErr(w, 400, "узел «"+h.Name+"»: укажите команду, которая выводит конфигурацию")
			return
		}
	}
	validateParents(&c)
	a.mu.Lock()
	now := time.Now()
	c.UpdatedAt = now
	old := a.findClient(c.ID)
	if old == nil {
		c.ID = newID()
		c.CreatedAt = now
		// added only through their own validated API (unique Syslog address)
		c.ComplianceAssets, c.NetworkDevices, c.NetworkLogs = nil, nil, nil
		if c.AgentKey == "" {
			c.AgentKey = newKey()
		}
		a.data.Clients = append(a.data.Clients, &c)
		a.logLocked("info", c.ID, "Добавлен клиент: "+c.Name, "")
	} else {
		c.CreatedAt = old.CreatedAt
		c.AgentKey = old.AgentKey
		c.Paused, c.PausedUntil = old.Paused, old.PausedUntil
		c.Deadlines = old.Deadlines // edited in «Сроки», not in the client form
		c.Works = old.Works         // edited in «Учёт времени», not in the client form
		c.Recurring = old.Recurring // edited in «Учёт времени» → «Регламент», not in the client form
		c.NetGuard = old.NetGuard   // edited in «Безопасность → Контроль сети», not in the client form
		// edited in «Соответствие ОАЦ РБ», not in the client form: an open
		// form must not bring back deleted records or drop new ones
		c.ComplianceAssets, c.NetworkDevices = old.ComplianceAssets, old.NetworkDevices
		c.NetworkLogs = nil // kept in networklogs.json
		if c.Rate < 0 {
			c.Rate = 0
		}
		if c.HoursBudget < 0 {
			c.HoursBudget = 0
		}
		*old = c
		// reset schedule so that changes take effect immediately
		for _, h := range c.Hosts {
			if st := a.status[h.ID]; st != nil {
				st.next = time.Time{}
				if h.HW && (st.HW == nil || !st.HW.OK) {
					st.hwNext = time.Time{} // e.g. the password was fixed: poll now
				}
			}
		}
	}
	a.mu.Unlock()
	a.requestSave()
	a.wake()
	select {
	case a.expiryWake <- struct{}{}:
	default:
	}
	writeJSON(w, map[string]string{"id": c.ID})
}

func (a *App) apiDeleteClient(w http.ResponseWriter, id string) {
	a.mu.Lock()
	for i, c := range a.data.Clients {
		if c.ID == id {
			a.data.Clients = append(a.data.Clients[:i], a.data.Clients[i+1:]...)
			for _, al := range a.alerts {
				if al.ClientID == id && al.Active {
					a.resolveLocked(al.Key, "", true)
				}
			}
			for aid, r := range a.agents {
				if r.ClientID == id {
					delete(a.agents, aid)
					a.history.Delete("agent:" + aid + ":")
				}
			}
			for _, h := range c.Hosts {
				a.history.Delete("host:" + h.ID + ":")
				a.history.Delete("snmp:" + h.ID + ":")
				a.history.Delete("rtemp:" + h.ID)
			}
			a.logLocked("info", "", "Удалён клиент: "+c.Name, "")
			break
		}
	}
	a.mu.Unlock()
	a.requestSave()
	select {
	case a.agentSave <- struct{}{}:
	default:
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *App) apiPause(w http.ResponseWriter, r *http.Request, id string) {
	var req struct {
		Paused  bool `json:"paused"`
		Minutes int  `json:"minutes"`
	}
	readJSON(r, &req)
	ok := a.SetPause(id, req.Paused, req.Minutes, "")
	writeJSON(w, map[string]bool{"ok": ok})
}

// SetPause switches the maintenance mode of a client.
func (a *App) SetPause(id string, paused bool, minutes int, source string) bool {
	a.mu.Lock()
	c := a.findClient(id)
	if c != nil {
		c.Paused = paused
		c.PausedUntil = time.Time{}
		if paused && minutes > 0 {
			c.PausedUntil = time.Now().Add(time.Duration(minutes) * time.Minute)
		}
		src := ""
		if source != "" {
			src = " (" + source + ")"
		}
		if paused {
			for _, al := range a.alerts {
				if al.ClientID == id && al.Active {
					a.resolveLocked(al.Key, "", true)
				}
			}
			until := "до отмены"
			if !c.PausedUntil.IsZero() {
				until = "до " + c.PausedUntil.Format("02.01 15:04")
			}
			a.logLocked("info", id, "Режим обслуживания: "+c.Name, "Уведомления по клиенту отключены "+until+src)
		} else {
			a.logLocked("info", id, "Мониторинг возобновлён: "+c.Name, src)
		}
	}
	a.mu.Unlock()
	a.requestSave()
	a.wake()
	return c != nil
}

func (a *App) apiRegenKey(w http.ResponseWriter, id string) {
	a.mu.Lock()
	c := a.findClient(id)
	key := ""
	if c != nil {
		c.AgentKey = newKey()
		key = c.AgentKey
	}
	a.mu.Unlock()
	a.requestSave()
	writeJSON(w, map[string]string{"agentKey": key})
}

func (a *App) apiEvents(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 3000 {
		limit = 500
	}
	sev := r.URL.Query().Get("severity")
	q := strings.ToLower(r.URL.Query().Get("q"))
	a.mu.RLock()
	defer a.mu.RUnlock()
	var out []LogEvent
	for i := len(a.events) - 1; i >= 0 && len(out) < limit; i-- {
		e := a.events[i]
		if ownScriptNoise(e.Title) {
			continue // служебные скрипты панели: мусорные тревоги до 1.0.230 не показываем
		}
		if sev != "" && e.Severity != sev {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(e.Title+" "+e.Message+" "+e.Client), q) {
			continue
		}
		out = append(out, e)
	}
	writeJSON(w, out)
}

func (a *App) apiSaveSettings(w http.ResponseWriter, r *http.Request) {
	var s Settings
	if err := readJSON(r, &s); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	a.mu.Lock()
	old := a.data.Settings
	s.GUIToken = old.GUIToken
	// server / workstation settings are changed on their own endpoints
	s.Role, s.RemoteAllow, s.RemoteUsers = old.Role, old.RemoteAllow, old.RemoteUsers
	s.RemoteServer, s.RemoteFP, s.RemoteToken, s.RemoteTokenEnc = old.RemoteServer, old.RemoteFP, old.RemoteToken, ""
	// failover settings are changed on remote/failover and local/failover
	s.FailoverKey, s.StandbyOff, s.FailoverOff, s.FailoverAfterSec = old.FailoverKey, old.StandbyOff, old.FailoverOff, old.FailoverAfterSec
	s.OnCall = old.OnCall               // changed on /api/oncall
	s.SecFilters = old.SecFilters       // changed on /api/security/filters
	s.TotpSecret = old.TotpSecret       // changed on /api/security/totp
	s.ScriptAllow = old.ScriptAllow     // changed on /api/security/scripts
	s.ConsoleUsers = old.ConsoleUsers   // changed on /api/console-users
	s.AlertLegit = old.AlertLegit       // changed on /api/alerts/legit (legit.go)
	s.HWNotesHidden = old.HWNotesHidden // changed on /api/hw-notes/* (hwnotes.go)
	s.Push = old.Push                   // changed on /api/push (push.go)
	keepSecretEnc(&s, old)              // секреты под DPAPI — не из запроса (keystore.go)
	if r.Header.Get("X-NM-Role") != "" {
		// audit A-07: the program started by the Winbox button is a setting
		// of this computer; another administrator's workstation cannot set it
		s.WinboxPath = old.WinboxPath
	}
	if s.AgentKey == "" {
		s.AgentKey = old.AgentKey
	}
	if s.MailPass == "" { // a workstation never sees the mail password (X-NM-Role) — keep the stored one
		s.MailPass = old.MailPass
	}
	if s.RustDeskPassword == "" { // пароль не показывается рабочим местам — пустое поле не затирает сохранённый
		s.RustDeskPassword = old.RustDeskPassword
	}
	if s.AutoInstallPass == "" { // пароль автоустановки — как RustDeskPassword
		s.AutoInstallPass = old.AutoInstallPass
	}
	if s.GUIPort < 1 || s.GUIPort > 65535 {
		s.GUIPort = old.GUIPort
	}
	if s.AgentPort < 1 || s.AgentPort > 65535 {
		s.AgentPort = old.AgentPort
	}
	if s.DefaultInterval < 5 {
		s.DefaultInterval = 5
	}
	if s.DefaultTimeout < 100 {
		s.DefaultTimeout = 100
	}
	if s.FailThreshold < 1 {
		s.FailThreshold = 1
	}
	if s.AgentInterval < 10 {
		s.AgentInterval = 10
	}
	if s.AgentOfflineMin < 2 {
		s.AgentOfflineMin = 2
	}
	if s.PCStaleDays < 1 {
		s.PCStaleDays = pcStaleDefault
	} else if s.PCStaleDays > 365 {
		s.PCStaleDays = 365
	}
	if s.UpdateHours < 1 {
		s.UpdateHours = 1
	}
	s.TelegramDaily = strings.TrimSpace(s.TelegramDaily)
	if _, ok := parseHM(s.TelegramDaily); !ok {
		s.TelegramDaily = ""
	}
	s.HeartbeatURL = strings.TrimSpace(s.HeartbeatURL)
	if s.HeartbeatURL != "" && !strings.HasPrefix(s.HeartbeatURL, "http://") && !strings.HasPrefix(s.HeartbeatURL, "https://") {
		a.mu.Unlock()
		writeErr(w, 400, "адрес heartbeat должен начинаться с https://")
		return
	}
	s.DataBackupDir = strings.TrimSpace(s.DataBackupDir)
	s.DataBackupPasswordEnc = ""
	fixSettings(&s)
	a.data.Settings = s
	a.mu.Unlock()
	a.requestSave()
	a.applyAutostart()
	if old.AgentPort != s.AgentPort || old.AgentTLS != s.AgentTLS || old.AgentListen != s.AgentListen {
		a.restartAgentServer()
	}
	msg := ""
	if old.GUIPort != s.GUIPort {
		msg = "Порт интерфейса изменится после перезапуска программы"
	}
	writeJSON(w, map[string]string{"ok": "1", "message": msg})
}

func (a *App) apiGetAgent(w http.ResponseWriter, id string) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	r := a.agents[id]
	if r == nil {
		writeErr(w, 404, "агент не найден")
		return
	}
	var alerts []*Alert
	for _, al := range a.alerts {
		if al.Active && !al.Approved && al.AgentID == id {
			alerts = append(alerts, al)
		}
	}
	rec := *r // a shallow copy: the history is capped for the page (the full one is in the database)
	if len(rec.Logons) > 500 {
		rec.Logons = append([]report.LogonEvent{}, rec.Logons[len(rec.Logons)-500:]...)
	}
	// Страница оборудования показывает расписание опроса узла (1.0.247):
	// hwNext — время следующего планового опроса, hwBusy — опрос идёт сейчас.
	// Для узлов «через агента» плановый опрос делает сам агент (панель не знает
	// его внутреннего расписания), поэтому hwNext отдаётся только для узлов,
	// которые планировщик панели опрашивает сам; hwBusy честно показывается
	// всегда — в том числе когда «Опросить сейчас» запустил опрос панелью.
	hwNext, hwBusy := time.Time{}, false
	if r.isHW() && r.HostID != "" {
		if st := a.status[r.HostID]; st != nil {
			hwBusy = st.hwBusy
			if cl := a.findClient(r.ClientID); cl != nil {
				if h := a.findHostIn(cl, r.HostID); h != nil && h.Conn != "agent" {
					hwNext = st.hwNext
				}
			}
		}
	}
	writeJSON(w, map[string]interface{}{"agent": &rec, "summary": a.summarizeAgent(r, a.data.Settings), "alerts": alerts,
		"hwNext": hwNext, "hwBusy": hwBusy,
		"vmHost": a.vmHostLocked(r), "vmAgents": a.vmAgentsLocked(r), "vmIps": a.vmIPsLocked(r),
		"hwNotes": a.hwNotesLocked(r), "hwNotesHidden": len(a.data.Settings.HWNotesHidden),
		"backupVerdicts": backupVerdictsLocked(r, a.data.Settings), "keyEvents": keyEvents(r.Report),
		"security": a.secViewLocked(r, a.data.Settings, time.Now()),
		"osLife":   agentOSLife(r, time.Now()),
		"swBanned": a.swBannedLocked(r), "activation": activationState(softwareOf(r)),
		"checkCats": checkCatsFor(r.reportOS()), "checksOff": a.checksOffLocked(r), "svcChoices": a.svcChoicesLocked(r, a.data.Settings),
		"autoPc": autoIsPC(r), "pcStaleDays": a.data.Settings.PCStaleDays,
		"room": a.roomViewLocked(r, a.data.Settings, time.Now()), "fans": fanView(r, time.Now())})
}

func (a *App) apiDeleteAgent(w http.ResponseWriter, id string) {
	a.mu.Lock()
	for _, al := range a.alerts {
		if al.AgentID == id && al.Active {
			a.resolveLocked(al.Key, "", true)
		}
	}
	delete(a.agents, id)
	a.history.Delete("agent:" + id + ":")
	a.mu.Unlock()
	select {
	case a.agentSave <- struct{}{}:
	default:
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *App) apiAssignAgent(w http.ResponseWriter, r *http.Request, id string) {
	var req struct {
		ClientID string `json:"clientId"`
	}
	readJSON(r, &req)
	a.mu.Lock()
	if rec := a.agents[id]; rec != nil {
		if rec.ClientID != req.ClientID {
			a.agentLeftClientLocked(rec, rec.ClientID, time.Now())
		}
		rec.ClientID = req.ClientID
		rec.NoAutoAssign = req.ClientID == ""
		for _, al := range a.alerts {
			if al.AgentID == id {
				al.ClientID = req.ClientID
			}
		}
	}
	a.mu.Unlock()
	select {
	case a.agentSave <- struct{}{}:
	default:
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *App) apiImport(w http.ResponseWriter, r *http.Request) {
	var d dataFile
	if err := readJSON(r, &d); err != nil {
		writeErr(w, 400, "неверный файл: "+err.Error())
		return
	}
	a.mu.Lock()
	saveData(a.dir, a.data)
	b, _ := os.ReadFile(filepath.Join(a.dir, "data.json"))
	os.WriteFile(filepath.Join(a.dir, "data.before-import-"+time.Now().Format("20060102-150405")+".json"), b, 0600)
	n := 0
	for _, c := range d.Clients {
		if c == nil || c.Name == "" {
			continue
		}
		if c.ID == "" || a.findClient(c.ID) != nil {
			c.ID = newID()
		}
		if c.AgentKey == "" {
			c.AgentKey = newKey()
		}
		for _, h := range c.Hosts {
			cleanHost(h)
			if h.ID == "" {
				h.ID = newID()
			}
			if h.Password == "" && h.PasswordEnc != "" {
				h.Password = unprotect(h.PasswordEnc)
			}
		}
		if c.Secrets == "" && c.SecretsEnc != "" {
			c.Secrets = unprotect(c.SecretsEnc)
		}
		a.data.Clients = append(a.data.Clients, c)
		n++
	}
	a.logLocked("info", "", fmt.Sprintf("Импортировано клиентов: %d", n), "")
	a.mu.Unlock()
	a.requestSave()
	a.wake()
	writeJSON(w, map[string]int{"imported": n})
}

func (a *App) apiFirewall(w http.ResponseWriter) {
	s := a.Settings()
	if err := openFirewall(s.AgentPort, s.GUINetwork, s.GUIPort); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// openFirewall adds the inbound rule for the agent port (asks for elevation).
//
// 1.0.19: the rule is for the port only, without program= — the rule tied to
// the exe path stopped working when Zentrix CSL was started from another file
// (portable ZentrixCSL-1.0.N.exe of the releases, a moved folder). Besides,
// inbound rules of this exe are deleted first: when Zentrix CSL starts for the
// first time Windows asks about network access, and a VPN adapter (Radmin
// 26.x.x.x is an «unidentified», i.e. public network) left unticked gets a
// BLOCK rule for the program, which beats any allow rule — ping works, but
// agents get a timeout on the port.
func openFirewall(agentPort int, guiNet bool, guiPort int) error {
	exe, _ := os.Executable()
	return winapi.ShellExecute("runas", "cmd.exe", firewallArgs(agentPort, guiNet, guiPort, exe), "", 0)
}

func firewallArgs(agentPort int, guiNet bool, guiPort int, exe string) string {
	cmds := []string{}
	if exe != "" {
		cmds = append(cmds, fmt.Sprintf(`netsh advfirewall firewall delete rule name=all dir=in program="%s"`, exe))
	}
	cmds = append(cmds,
		`netsh advfirewall firewall delete rule name="Zentrix CSL Agents"`,
		fmt.Sprintf(`netsh advfirewall firewall add rule name="Zentrix CSL Agents" dir=in action=allow protocol=TCP localport=%d profile=any`, agentPort))
	// правило для панели (1.0.187): без него «Панель доступна с других
	// компьютеров» работает до первого скана портов — GUI-порт закрыт
	if guiNet && guiPort > 0 && guiPort != agentPort {
		cmds = append(cmds,
			`netsh advfirewall firewall delete rule name="Zentrix CSL GUI"`,
			fmt.Sprintf(`netsh advfirewall firewall add rule name="Zentrix CSL GUI" dir=in action=allow protocol=TCP localport=%d profile=any`, guiPort))
	}
	return "/c " + strings.Join(cmds, " & ")
}

// ---------------------------------------------------------------- agent server

func (a *App) restartAgentServer() {
	a.mu.Lock()
	old := a.agentSrv
	a.agentSrv = nil
	s := a.data.Settings
	a.mu.Unlock()
	if old != nil {
		old.Close()
	}
	if !s.AgentListen {
		return
	}
	srv := &http.Server{Addr: fmt.Sprintf(":%d", s.AgentPort), Handler: a.agentHandler(), ReadHeaderTimeout: 15 * time.Second, ReadTimeout: 60 * time.Second,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: maxHeaderBytes, ErrorLog: log.New(tlsErrLog{a}, "", 0)} // TLS noise from port scanners is ignored, agents rejecting the certificate are noted
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		log.Printf("agent server: %v", err)
		a.mu.Lock()
		a.logLocked("warning", "", "Не удалось открыть порт для агентов "+strconv.Itoa(s.AgentPort), err.Error())
		a.mu.Unlock()
		return
	}
	if s.AgentTLS {
		cert, fp, err := loadOrCreateCert(a.dir)
		if err != nil {
			log.Printf("tls: %v", err)
			ln.Close()
			return
		}
		a.certFP = fp
		ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	}
	a.mu.Lock()
	a.agentSrv = srv
	a.mu.Unlock()
	log.Printf("Приём отчётов агентов на порту %d (TLS: %v)", s.AgentPort, s.AgentTLS)
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("agent server: %v", err)
		}
	}()
}

// agentHandler serves the agent port: agent reports, workstations and
// browsers of other administrators. The standby server copy is served by the
// listener of the workstation (standby.go).
func (a *App) agentHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/ping", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]string{"service": "Zentrix CSL", "version": version.Version})
	})
	mux.HandleFunc("/api/failover/ping", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]interface{}{"service": "Zentrix CSL", "version": version.Version, "standby": a.standby != nil, "server": true})
	})
	mux.HandleFunc("/api/v1/report", a.handleAgentReport)
	// зеркало релиза для агентов (mirror.go, 1.0.297): лёгкий главный агент
	// берёт здесь обновления для агентов своей сети (в том числе Linux)
	mux.HandleFunc(updater.RelayLatestPath, a.handleAgentRelease)
	mux.HandleFunc(updater.RelayAssetPath, a.handleAgentRelease)
	mux.Handle("/", a.remoteHandler()) // workstations and browsers of other administrators
	return mux
}

func (a *App) handleAgentReport(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeErr(w, 405, "method not allowed")
		return
	}
	key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	remote, _, _ := net.SplitHostPort(r.RemoteAddr)
	if !a.agentKeyKnown(key) {
		// the report is not decoded without a valid key (A-25): only the
		// host name is taken for the list of rejected reports
		var host, ver string
		if body, done, err := agentBody(r, agentMetaMax); err == nil {
			host, ver = peekReportMeta(body)
			done()
		}
		a.mu.Lock()
		a.noteRejectedLocked(remote, host, ver, "неверный ключ агента", time.Now())
		a.mu.Unlock()
		time.Sleep(time.Second) // slow down key guessing
		writeErr(w, 403, "неверный ключ агента")
		return
	}
	body, done, err := agentBody(r, agentJSONMax+1)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	raw, err := readLimited(body, agentJSONMax)
	done()
	if err == nil {
		if jsonlimit.Check(raw, jsonlimit.Limits{Array: agentArrMax, Containers: agentElemMax, Depth: agentDepthMax}) != nil {
			err = errors.New("слишком много элементов в отчёте")
		}
	}
	var rep report.Report
	if err == nil {
		err = json.Unmarshal(raw, &rep)
	}
	if err != nil {
		host, ver := rep.Hostname, rep.AgentVersion
		if host == "" && len(raw) > 0 {
			host, ver = peekReportMeta(io.LimitReader(bytes.NewReader(raw), agentMetaMax))
		}
		a.mu.Lock()
		a.noteRejectedLocked(remote, host, ver, "отчёт не прочитан ("+trimRunes(err.Error(), 120)+")", time.Now())
		a.mu.Unlock()
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	reply, err := a.handleReportVia(key, remote, r.Header.Get(relayHdr), r.Header.Get(relayPeerHdr), &rep)
	if err != nil {
		a.mu.Lock()
		a.noteRejectedLocked(remote, rep.Hostname, rep.AgentVersion, err.Error(), time.Now())
		a.mu.Unlock()
		time.Sleep(time.Second) // slow down key guessing
		writeErr(w, 403, err.Error())
		return
	}
	writeJSON(w, reply)
}

// loadOrCreateCert returns the self-signed TLS certificate for the agent
// endpoint and its SHA-256 fingerprint (agents pin it).
func loadOrCreateCert(dir string) (tls.Certificate, string, error) {
	certPath := filepath.Join(dir, "agent-cert.pem")
	if cert, err := loadAgentKeyPair(dir); err == nil {
		sum := sha256.Sum256(cert.Certificate[0])
		return cert, hex.EncodeToString(sum[:]), nil
	} else if _, e1 := os.Stat(certPath); e1 == nil {
		if _, e2 := os.Stat(filepath.Join(dir, agentKeyFileEnc)); e2 == nil {
			// ключ есть, но не расшифрован (keystore.go): новый сертификат
			// отключил бы все агенты (они «пришпилены» к отпечатку)
			return tls.Certificate{}, "", fmt.Errorf("сертификат порта агентов не открыт: %v. Запустите Zentrix CSL под той учётной записью Windows, под которой он работал, или перенесите данные кнопкой «Перенос»", err)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	host, _ := os.Hostname()
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "Zentrix CSL " + host, Organization: []string{"Zentrix CSL"}},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().AddDate(20, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600)
	writeAgentKeyPEM(dir, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}))
	cert, err := loadAgentKeyPair(dir)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	sum := sha256.Sum256(der)
	return cert, hex.EncodeToString(sum[:]), nil
}

// sessionUsers: the users logged on to an agent's computer for the lists
// (nothing when the agent is offline: the list would be stale).
func sessionUsers(ss []report.UserSession, online bool) []string {
	if !online {
		return nil
	}
	var out []string
	for _, x := range ss {
		if len(out) >= 5 {
			break
		}
		if x.State == "active" {
			out = append(out, x.User)
		}
	}
	for _, x := range ss {
		if len(out) >= 5 {
			break
		}
		if x.State != "active" {
			out = append(out, x.User+" (отключён)")
		}
	}
	return out
}

// esxiHostRes: процессор и память хоста(-ов) ESXi для страницы «VM» (1.0.299).
func esxiHostRes(hw *report.Hardware) *hostRes {
	if hw == nil || (hw.CPUReserveMhz == 0 && hw.MemoryMB == 0) {
		return nil
	}
	h := &hostRes{CPUThr: hw.CPUThreads, MemGB: float64(hw.MemoryMB) / 1024, UsedGB: float64(hw.MemoryUsageMB) / 1024}
	if hw.CPUReserveMhz > 0 {
		h.CPU = float64(hw.CPUUsageMHz) * 100 / float64(hw.CPUReserveMhz)
	}
	if hw.MemoryMB > 0 {
		h.Mem = float64(hw.MemoryUsageMB) * 100 / float64(hw.MemoryMB)
	}
	hosts := map[string]bool{}
	for _, vm := range hw.VMs {
		hosts[vm.Host] = true
		if vm.Power != "poweredOn" {
			continue
		}
		h.VCPU += vm.VCPU
		h.VMMemGB += float64(vm.MemMB) / 1024
	}
	h.MultiHost = len(hosts) > 1
	return h
}

// hvHostRes: процессор и память сервера Hyper-V для страницы «VM» (1.0.299):
// загрузка — из отчёта агента самого сервера.
func hvHostRes(rep *report.Report) *hostRes {
	hv := rep.HyperV
	total := hv.MemTotal
	if total == 0 {
		total = rep.MemTotal
	}
	h := &hostRes{CPU: rep.CPU, CPUThr: hv.LogicalCPUs, Mem: rep.MemPct, MemGB: float64(total) / (1 << 30)}
	if total > 0 {
		h.UsedGB = h.MemGB * rep.MemPct / 100
	}
	for _, vm := range hv.VMs {
		if vm.State != "Running" {
			continue
		}
		h.VCPU += vm.VCPU
		h.VMMemGB += float64(vm.MemAssign) / (1 << 30)
	}
	return h
}
