package admin

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/updater"
	"github.com/zigorminsk-debug/dashboard-client/internal/version"
	"github.com/zigorminsk-debug/dashboard-client/internal/vpn"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

// ---------------------------------------------------------------- quick actions

func openPath(p string) {
	if err := winapi.OpenURL(p); err != nil {
		fmt.Fprintln(os.Stderr, "open:", err)
	}
}

// hostAddrText is the address of a host for messages and reports:
// "93.84.1.2", "WireGuard 10.8.0.5" or "93.84.1.2 / Radmin VPN 26.1.2.3".
func hostAddrText(h *Host) string {
	switch {
	case h.Conn == "agent":
		return "LAN " + h.Address
	case h.Conn == "vpn":
		return vpn.Title(h.VPN) + " " + h.VPNIP
	case h.Conn == "auto" && h.VPNIP != "":
		if h.Address == "" {
			return vpn.Title(h.VPN) + " " + h.VPNIP
		}
		return h.Address + " / " + vpn.Title(h.VPN) + " " + h.VPNIP
	}
	return h.Address
}

// hostTarget returns the address used to connect to a host (the VPN IP when
// the host is reachable only through a VPN or the last check used it).
func (a *App) hostTargetLocked(h *Host) string {
	addr := h.Address
	if h.Conn == "vpn" && h.VPNIP != "" {
		addr = h.VPNIP
	} else if h.Conn == "auto" && h.VPNIP != "" {
		if st := a.status[h.ID]; (st != nil && st.Via == "vpn") || addr == "" {
			addr = h.VPNIP
		}
	}
	if hh, _, err := net.SplitHostPort(addr); err == nil {
		addr = hh
	}
	return addr
}

func (a *App) findHostLocked(id string) (*Client, *Host) {
	for _, c := range a.data.Clients {
		for _, h := range c.Hosts {
			if h.ID == id {
				return c, h
			}
		}
	}
	return nil, nil
}

// rdpFile renders an .rdp connection file.
func rdpFile(addr string, port int, user string) string {
	// audit: a line break in the address or login would add settings to the file
	addr, user = oneLine(addr), oneLine(user)
	full := addr
	if port > 0 && port != 3389 {
		full = net.JoinHostPort(addr, strconv.Itoa(port))
	}
	lines := []string{
		"full address:s:" + full,
		"prompt for credentials:i:0",
		"administrative session:i:0",
		"screen mode id:i:2",
		"use multimon:i:0",
		"session bpp:i:32",
		"compression:i:1",
		"keyboardhook:i:2",
		"audiomode:i:0",
		"redirectclipboard:i:1",
		"redirectprinters:i:0",
		"redirectdrives:i:0",
		"autoreconnection enabled:i:1",
		"authentication level:i:2",
		"negotiate security layer:i:1",
		"enablecredsspsupport:i:1",
	}
	if user != "" {
		lines = append(lines, "username:s:"+user)
	}
	return strings.Join(lines, "\r\n") + "\r\n"
}

var safeFileRe = regexp.MustCompile(`[^\p{L}\p{N}._-]+`)

func oneLine(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}

type actionReq struct {
	Host   string `json:"host"`
	Action string `json:"action"` // rdp, web, winbox, rdpfile
}

// actionTarget is what a quick action needs to know about a host; a
// workstation asks the server for it (GET actiontarget/<host>) and starts
// RDP / Winbox / the browser on its own desktop.
type actionTarget struct {
	Host   Host   `json:"host"`
	Addr   string `json:"addr"`
	Client string `json:"client"`
}

func (a *App) actionTargetFor(hostID string, withPassword bool) (*actionTarget, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	c, h := a.findHostLocked(hostID)
	if h == nil {
		return nil, false
	}
	t := &actionTarget{Host: *h, Addr: a.hostTargetLocked(h), Client: c.Name}
	t.Host.PasswordEnc, t.Host.SNMPCommunity = "", ""
	if !withPassword {
		t.Host.Password = ""
	}
	return t, true
}

func (a *App) apiActionTarget(w http.ResponseWriter, r *http.Request, hostID string) {
	t, ok := a.actionTargetFor(hostID, r.Header.Get("X-NM-Role") != "view")
	if !ok {
		writeErr(w, 404, "узел не найден")
		return
	}
	writeJSON(w, t)
}

func (a *App) apiAction(w http.ResponseWriter, r *http.Request) {
	var req actionReq
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	t, ok := a.actionTargetFor(req.Host, true)
	if !ok {
		writeErr(w, 404, "узел не найден")
		return
	}
	a.runAction(w, req.Action, t, a.Settings().WinboxPath)
}

// apiActionWorkstation: before 1.0.22 a workstation forwarded quick actions
// to the server, which started mstsc / Winbox on the server's desktop and put
// the password into the server's Credential Manager (security audit A-07).
func (a *App) apiActionWorkstation(w http.ResponseWriter, r *http.Request) {
	var req actionReq
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var t actionTarget
	if err := a.conn().do(r.Context(), "GET", "actiontarget/"+url.PathEscape(req.Host), nil, &t); err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	// the workstation's own path to winbox.exe; the server's one only when
	// the same file exists here (the server's settings are not trusted to
	// name a program to start on this computer)
	winbox := a.Settings().WinboxPath
	if winbox == "" {
		var s struct {
			WinboxPath string `json:"winboxPath"`
		}
		if a.conn().do(r.Context(), "GET", "settings", nil, &s) == nil && localWinbox(s.WinboxPath) {
			winbox = s.WinboxPath
		}
	}
	a.runAction(w, req.Action, &t, winbox)
}

// localWinbox: a local (not network) path to an existing winbox*.exe.
func localWinbox(p string) bool {
	p = strings.TrimSpace(p)
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(p, "\\", "/")))
	if p == "" || strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, "//") || !strings.HasPrefix(base, "winbox") || !strings.HasSuffix(base, ".exe") {
		return false
	}
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

// webURL: the address opened by the «web» quick action — http(s) only
// (ShellExecute would start a program for file://, UNC paths and the like).
func webURL(u string) (string, bool) {
	u = strings.TrimSpace(u)
	if !strings.Contains(u, "://") {
		u = "http://" + u
	}
	p, err := url.Parse(u)
	if err != nil || (p.Scheme != "http" && p.Scheme != "https") || p.Host == "" || strings.ContainsAny(u, "\"\r\n") {
		return "", false
	}
	return p.String(), true
}

func (a *App) runAction(w http.ResponseWriter, action string, t *actionTarget, winbox string) {
	hc, addr, cname := &t.Host, t.Addr, t.Client
	if addr == "" {
		writeErr(w, 400, "у узла не указан адрес")
		return
	}
	switch action {
	case "rdp", "rdpfile":
		port := hc.RDPPort
		dir := filepath.Join(a.dir, "rdp")
		os.MkdirAll(dir, 0700)
		name := safeFileRe.ReplaceAllString(cname+"_"+hc.Name, "_") + ".rdp"
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(rdpFile(addr, port, hc.Login)), 0600); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if action == "rdpfile" {
			openPath(dir)
			writeJSON(w, map[string]string{"path": path})
			return
		}
		if !winapi.Supported {
			writeErr(w, 400, "доступно только в Windows")
			return
		}
		// store the password in Windows Credential Manager so mstsc logs
		// in without asking (same as "remember me" in the RDP client)
		if hc.Login != "" && hc.Password != "" {
			target := "TERMSRV/" + addr
			cmd := exec.Command("cmdkey", "/generic:"+target, "/user:"+hc.Login, "/pass:"+hc.Password)
			hideWindow(cmd)
			cmd.Run()
		}
		cmd := exec.Command("mstsc.exe", path)
		if err := cmd.Start(); err != nil {
			writeErr(w, 500, "не удалось запустить mstsc: "+err.Error())
			return
		}
		go cmd.Wait()
		writeJSON(w, map[string]bool{"ok": true})
	case "web":
		u := strings.TrimSpace(hc.WebURL)
		if u == "" {
			u = "http://" + addr
		} else if !strings.Contains(u, "://") {
			u = "http://" + u
		}
		if hc.WebURL != "" && hc.Conn != "direct" && addr != hc.Address && hc.Address != "" {
			// the configured URL uses the public address; use the VPN address instead
			u = strings.Replace(u, hc.Address, addr, 1)
		}
		u, ok := webURL(u)
		if !ok {
			writeErr(w, 400, "веб-адрес узла должен начинаться с http:// или https://")
			return
		}
		openPath(u)
		writeJSON(w, map[string]string{"url": u})
	case "winbox":
		if winbox == "" {
			writeErr(w, 400, "укажите путь к winbox.exe в настройках (раздел «Быстрые действия»)")
			return
		}
		args := []string{addr}
		if hc.Login != "" {
			args = append(args, hc.Login, hc.Password)
		}
		cmd := exec.Command(winbox, args...)
		if err := cmd.Start(); err != nil {
			writeErr(w, 500, "не удалось запустить Winbox: "+err.Error())
			return
		}
		go cmd.Wait()
		writeJSON(w, map[string]bool{"ok": true})
	default:
		writeErr(w, 400, "неизвестное действие")
	}
}

// ---------------------------------------------------------------- agent commands

// PendingCommand is a command waiting to be picked up by an agent.
type PendingCommand struct {
	report.Command
	AgentID string    `json:"agentId"`
	Created time.Time `json:"created"`
	Sent    time.Time `json:"sent,omitempty"`
}

// CommandLog is a finished (or pending) command shown in the UI.
type CommandLog struct {
	ID      string     `json:"id"`
	Action  string     `json:"action"`
	Arg     string     `json:"arg,omitempty"`
	Created time.Time  `json:"created"`
	Sent    *time.Time `json:"sent,omitempty"`
	Done    *time.Time `json:"done,omitempty"`
	OK      bool       `json:"ok"`
	Output  string     `json:"output,omitempty"`
	Status  string     `json:"status"` // pending, sent, done, expired
}

var allowedCommands = map[string]string{
	"service-restart":  "Перезапуск службы",
	"service-start":    "Запуск службы",
	"service-stop":     "Остановка службы",
	"clean-temp":       "Очистка временных файлов",
	"spooler-clean":    "Очистка очереди печати",
	"rustdesk-install": "Установка RustDesk (удалённый доступ)",
	"reboot":           "Перезагрузка сервера (через 2 минуты)",
	"reboot-cancel":    "Отмена перезагрузки",
	"flush-dns":        "Сброс кэша DNS",
	"refresh":          "Обновление данных",
	"update-agent":     "Обновление агента",
	"lan-scan":         "Сканирование сети",
	"poll-hw":          "Опрос устройства (через агента)",
	"install-agent":    "Установка агента на компьютер сети",
	"install-agent-linux": "Установка агента на Linux-сервер по SSH",
	"wu-scan":          "Проверка обновлений Windows",
	"wu-install":       "Установка обновлений Windows",
	"wu-cancel":        "Отмена установки обновлений Windows",
	"sw-scan":          "Опись установленных программ",
	"sw-uninstall":    "Удаление установленной программы",
	"script-get":       "Чтение скрипта задания (анализ ИИ)",
	"psdiag":           "Поиск скрипта в журнале PowerShell (4104)",
	"avdiag":           "Разбор угрозы Defender (статус, процесс, скрипт)",
	"msg":              "Сообщение пользователям на экран",
	"rdp-on":           "Включить удалённый рабочий стол (RDP)",
	"rdp-off":          "Выключить удалённый рабочий стол (RDP)",
	"rdp-nla-on":       "Включить проверку NLA в RDP",
	"av-on":            "Включить защиту антивируса (Defender)",
	"av-off":           "Выключить защиту антивируса (Defender)",
	"amsi-on":          "Включить AMSI (провайдеры сканирования)",
	"amsi-off":         "Выключить AMSI (провайдеры сканирования)",
	"rustdesk-uninstall": "Удаление RustDesk",
	"av-update":        "Обновить базы антивируса (Defender)",
	"av-scan":          "Быстрая проверка антивируса (Defender, фоном)",
	"threat-heal":      "Лечение угрозы (процессы, карантин, автозагрузка)",
	"wol":              "Включить компьютер по сети (WOL)",
	"ps-as":            "PowerShell от имени администратора",
	"wpi-list":         "Список программ папки WPI (главный агент)",
	"sw-install":       "Установка программ из папки WPI",
}

var cmdServiceRe = regexp.MustCompile(`^[A-Za-z0-9_.$@ -]{1,80}$`)

// queueCommand adds a command for an agent.
func (a *App) queueCommandLocked(agentID, action, arg string) (*CommandLog, error) {
	if action == "install-agent" {
		// needs a login: only through «Установить агента» (install.go)
		return nil, fmt.Errorf("установка агента запускается кнопкой «⬇ Агент» на вкладке клиента «Устройства»")
	}
	cl, _, err := a.queueLocked(agentID, action, arg, nil)
	return cl, err
}

// queueLocked: cred (install-agent) stays only in the in-memory pending
// command — not in CommandLog, the journal or the agent records.
func (a *App) queueLocked(agentID, action, arg string, cred *report.Credential) (*CommandLog, *PendingCommand, error) {
	rec := a.agents[agentID]
	if rec == nil {
		return nil, nil, fmt.Errorf("агент не найден")
	}
	if rec.isVirtual() {
		return nil, nil, fmt.Errorf("данные этого сервера получены не от агента Zentrix CSL (Zabbix-агент или опрос оборудования) — удалённые команды доступны только с агентом Zentrix CSL")
	}
	title, ok := allowedCommands[action]
	if !ok {
		return nil, nil, fmt.Errorf("недопустимая команда")
	}
	if rec.isLight() {
		return nil, nil, fmt.Errorf("на этом компьютере лёгкая версия агента (только мониторинг) — удалённые команды, установка программ и обновление по команде в ней отсутствуют. Для управления поставьте полную версию агента")
	}
	var pwd string
	if action == "rustdesk-install" && a.rustDeskOffLocked(rec) {
		name := ""
		if c := a.findClient(rec.ClientID); c != nil {
			name = c.Name
		}
		return nil, nil, fmt.Errorf("у клиента «%s» распространение RustDesk выключено — включите флажок «Устанавливать RustDesk» в карточке клиента", name)
	}
	if action == "rustdesk-install" {
		// payload arg: «url|server|key» — ссылка (пусто = официальный MSI с
		// сайта разработчика), адрес корпоративного сервера и ключ из Настроек;
		// постоянный пароль (1.0.110) идёт отдельным полем команды, не в arg:
		// старые агенты неизвестное поле JSON игнорируют, журнал его не видит
		u := strings.TrimSpace(a.data.Settings.RustDeskMSIURL)
		if u != "" && !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			return nil, nil, fmt.Errorf("ссылка на MSI должна начинаться с http:// или https://")
		}
		arg = u + "|" + strings.TrimSpace(a.data.Settings.RustDeskServer) + "|" + strings.TrimSpace(a.data.Settings.RustDeskKey)
		pwd = strings.TrimSpace(a.data.Settings.RustDeskPassword)
	}
	if action == "ps-as" {
		// PowerShell от имени учётной записи, введённой администратором
		// (1.0.113): креды, как у install-agent, живут только в памяти
		// pending-команды — в CommandLog и журнал не попадают
		if cred == nil || strings.TrimSpace(cred.User) == "" || cred.Password == "" {
			return nil, nil, fmt.Errorf("укажите логин и пароль учётной записи")
		}
		if strings.ContainsAny(cred.User+cred.Password, "\r\n\x00") {
			return nil, nil, fmt.Errorf("недопустимые символы в логине или пароле")
		}
		if strings.TrimSpace(arg) == "" {
			return nil, nil, fmt.Errorf("пустой скрипт")
		}
		if len(arg) > 100000 {
			return nil, nil, fmt.Errorf("скрипт слишком длинный (лимит 100000 знаков)")
		}
	}
	if strings.HasPrefix(action, "service-") && !cmdServiceRe.MatchString(arg) {
		return nil, nil, fmt.Errorf("неверное имя службы")
	}
	if action == "sw-scan" {
		if err := swCheckArg(rec, arg); err != nil {
			return nil, nil, err
		}
	}
	if action == "sw-uninstall" {
		// имя — только из описи этого компьютера (кнопка в списке программ):
		// панель не шлёт в установщик произвольные строки
		if err := swCheckUninstallArg(rec, arg); err != nil {
			return nil, nil, err
		}
	}
	if action == "msg" {
		timeout, text, err := parseMsgArg(arg)
		if err != nil {
			return nil, nil, err
		}
		arg = fmt.Sprintf("%d|%s", timeout, text) // the normalized form in the journal
	}
	if action == "wpi-list" {
		// папка: пустая и слишком длинная — здесь; что в ней — решает агент
		if strings.TrimSpace(arg) == "" {
			return nil, nil, fmt.Errorf("укажите папку с программами в настройках клиента")
		}
		if len(arg) > 300 {
			return nil, nil, fmt.Errorf("путь к папке слишком длинный (лимит 300 знаков)")
		}
	}
	if action == "sw-install" {
		if err := wpiCheckInstallArg(arg); err != nil {
			return nil, nil, err
		}
	}
	if action == "update-agent" {
		// агент перезапустится для установки новой версии: пауза тревоги
		// «агент не выходит на связь» до его следующего отчёта (grace.go, 1.0.66)
		rec.UpdateGrace = time.Now().Add(updateGraceMax)
	}
	if strings.HasPrefix(action, "wu-") {
		if err := wuCheckArg(rec, action, arg); err != nil {
			return nil, nil, err
		}
	}
	if rec.Report != nil && !rec.Report.CommandsEnabled {
		return nil, nil, fmt.Errorf("удалённые команды не поддерживаются или запрещены на этом сервере (нужен агент 1.0.3+ и TLS)")
	}
	if action == "update-agent" && rec.Report != nil && !agentCanUpdateCmd(rec.Report.AgentVersion) {
		return nil, nil, fmt.Errorf("агент %s ещё не умеет обновляться по команде (это появилось в 1.0.12). Он обновится сам: через 2 минуты после запуска службы и затем каждые 6 часов — перезапустите службу NetMonitorAgent на сервере или переустановите агент", rec.Report.AgentVersion)
	}
	if (action == "wpi-list" || action == "sw-install") && rec.Report != nil && !agentCanWPI(rec.Report.AgentVersion) {
		// список и установка — только с новыми агентами: старый не знает
		// ни команд, ни папки, ни проверки sha256 (WPI, 1.0.172)
		return nil, nil, fmt.Errorf("нужен агент %s и новее (на этом компьютере %s) — обновите агента", minWPI, rec.Report.AgentVersion)
	}
	if action == "sw-uninstall" && rec.Report != nil && !agentCanSWUninstall(rec.Report.AgentVersion) {
		// деинсталляция появилась в 1.0.175: старый агент команду не знает
		return nil, nil, fmt.Errorf("нужен агент %s и новее (на этом компьютере %s) — обновите агента", minSWUninstall, rec.Report.AgentVersion)
	}
	cmd := &PendingCommand{Command: report.Command{ID: newID(), Action: action, Arg: arg, Password: pwd, Cred: cred}, AgentID: agentID, Created: time.Now()}
	a.commands = append(a.commands, cmd)
	cl := &CommandLog{ID: cmd.ID, Action: action, Arg: arg, Created: cmd.Created, Status: "pending"}
	rec.Commands = append(rec.Commands, cl)
	if len(rec.Commands) > 50 {
		rec.Commands = rec.Commands[len(rec.Commands)-50:]
	}
	desc := title
	if arg != "" {
		preview := arg
		if action == "ps-as" { // скрипт в журнале — сокращённо, полный в таблице команд
			if rs := []rune(preview); len(rs) > 120 {
				preview = string(rs[:120]) + "…"
			}
		}
		desc += ": " + preview
	}
	a.logLocked("info", rec.ClientID, "Команда агенту "+rec.Hostname, desc)
	return cl, cmd, nil
}

// takeCommandsLocked returns the commands for an agent and marks them sent.
func (a *App) takeCommandsLocked(rec *AgentRec) []report.Command {
	var out []report.Command
	now := time.Now()
	keep := a.commands[:0]
	for _, c := range a.commands {
		if now.Sub(c.Created) > 15*time.Minute {
			a.commandStatusLocked(c.AgentID, c.ID, "expired", nil)
			continue
		}
		if c.AgentID == rec.ID {
			out = append(out, c.Command)
			c.Cred = nil // the login leaves Zentrix CSL with this reply only
			a.commandStatusLocked(c.AgentID, c.ID, "sent", nil)
			continue
		}
		keep = append(keep, c)
	}
	a.commands = keep
	return out
}

func (a *App) commandStatusLocked(agentID, id, status string, res *report.CommandResult) {
	rec := a.agents[agentID]
	if rec == nil {
		return
	}
	now := time.Now()
	for _, cl := range rec.Commands {
		if cl.ID != id {
			continue
		}
		cl.Status = status
		switch status {
		case "sent":
			cl.Sent = &now
		case "done":
			cl.Done = &now
			if res != nil {
				cl.OK, cl.Output = res.OK, res.Output
			}
		}
	}
}

// storeResultsLocked records command results from a report.
func (a *App) storeResultsLocked(rec *AgentRec, results []report.CommandResult) {
	for _, res := range results {
		r := res
		a.commandStatusLocked(rec.ID, r.ID, "done", &r)
		if r.Action == "script-get" {
			a.aiScriptDoneLocked(r.ID, r.Output, r.OK)
		}
		if r.Action == "psdiag" {
			a.psDiagDoneLocked(r.ID, r.Output, r.OK)
		}
		if r.Action == "avdiag" {
			a.avDiagDoneLocked(r.ID, r.Output, r.OK)
		}
		if r.Action == "wpi-list" {
			a.wpiStoreLocked(rec.ClientID, r.Output, r.OK)
		}
		state := "выполнена"
		if !r.OK {
			state = "ОШИБКА"
		}
		from := ""
		if strings.HasPrefix(r.ID, "local-") {
			from = " (из локальной консоли главного агента)" // agent/console.go
		}
		a.logLocked("info", rec.ClientID, fmt.Sprintf("Команда %s на %s %s%s", allowedCommands[r.Action], rec.Hostname, state, from), trimRunes(r.Output, 300))
	}
}

// minUpdateCmd is the first agent version that runs "update-agent".
const minUpdateCmd = "1.0.12"

func agentCanUpdateCmd(ver string) bool {
	return ver != "" && !updater.Newer(minUpdateCmd, ver)
}

// minWPI — первый агент с командами «wpi-list» (скан папки) и «sw-install»
// (WPI, 1.0.172): до этой версии команды не ставим ни на главного, ни на цели.
const minWPI = "1.0.172"

func agentCanWPI(ver string) bool {
	return ver != "" && !updater.Newer(minWPI, ver)
}

// minSWUninstall — первый агент с командой «sw-uninstall» (деинсталляция
// установленной программы по имени из описи, 1.0.175).
const minSWUninstall = "1.0.175"

func agentCanSWUninstall(ver string) bool {
	return ver != "" && !updater.Newer(minSWUninstall, ver)
}

// agentLatestLocked: the newest agent version to tell the agents about
// (Reply.AgentLatest): this Zentrix CSL's version or a newer published release
// found by the update check (every 30 minutes, update.go).
func (a *App) agentLatestLocked() string {
	v := ""
	if !updater.IsDev() {
		v = version.Version
	}
	if l := a.update.Latest; l != "" && (v == "" || updater.Newer(l, v)) {
		v = l
	}
	return v
}

// agentOutdated: the agent is older than this Zentrix CSL (agents and
// Zentrix CSL are released together, so this is the version to update to).
func agentOutdated(ver string) bool {
	return ver != "" && !updater.IsDev() && updater.Newer(version.Version, ver)
}

// apiUpdateAgents queues "update-agent" for every outdated agent that can
// run it ("Агенты" → «Обновить все агенты»).
func (a *App) apiUpdateAgents(w http.ResponseWriter) {
	out := struct {
		Queued  []string `json:"queued"`
		Old     []string `json:"old"`     // too old for the command: they update themselves every 6 h
		NoCmd   []string `json:"noCmd"`   // remote commands are off or no TLS
		Offline []string `json:"offline"` // will get the command when back online
		Light   []string `json:"light"`   // лёгкая версия (1.0.293): обновляется только установщиком
		Target  string   `json:"target"`
	}{Queued: []string{}, Old: []string{}, NoCmd: []string{}, Offline: []string{}, Light: []string{}, Target: version.Version}
	a.mu.Lock()
	stale := agentStale(a.data.Settings)
	for _, rec := range a.agents {
		if rec.isVirtual() || rec.Report == nil || !agentOutdated(rec.Report.AgentVersion) {
			continue
		}
		name := rec.Hostname + " (" + rec.Report.AgentVersion + ")"
		switch {
		case rec.isLight():
			out.Light = append(out.Light, name)
			continue
		case !agentCanUpdateCmd(rec.Report.AgentVersion):
			out.Old = append(out.Old, name)
			continue
		case !rec.Report.CommandsEnabled:
			out.NoCmd = append(out.NoCmd, name)
			continue
		}
		dup := false
		for _, c := range a.commands {
			if c.AgentID == rec.ID && c.Action == "update-agent" {
				dup = true
			}
		}
		if !dup {
			if _, err := a.queueCommandLocked(rec.ID, "update-agent", ""); err != nil {
				continue
			}
		}
		out.Queued = append(out.Queued, name)
		if time.Since(rec.LastSeen) > stale {
			out.Offline = append(out.Offline, name)
		}
	}
	a.mu.Unlock()
	a.requestAgentSave()
	for _, l := range [][]string{out.Queued, out.Old, out.NoCmd, out.Offline, out.Light} {
		sort.Strings(l)
	}
	writeJSON(w, out)
}

func (a *App) apiAgentCommand(w http.ResponseWriter, r *http.Request, id string) {
	var req struct {
		Action string `json:"action"`
		Arg    string `json:"arg"`
		// Cred: логин и пароль для «ps-as» — скрипт выполняется от имени
		// этой учётной записи; как у install-agent, живут только в памяти
		// (queueLocked), в CommandLog и журнал не попадают
		Cred *report.Credential `json:"cred"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if (req.Action == "msg" || req.Action == "ps-as" ||
		req.Action == "sw-install" || req.Action == "wpi-list" ||
		req.Action == "sw-uninstall") && r.Header.Get("X-NM-Role") == "view" {
		// a workstation with the «view» role shows nothing to users, does
		// not run scripts under entered credentials and does not install
		// or remove programs (WPI, 1.0.172; деинсталляция, 1.0.175)
		writeErr(w, 403, "недостаточно прав")
		return
	}
	if req.Action == "msg" {
		// подпись администратора (1.0.67): в окне видно, кто прислал сообщение
		if who, _ := url.QueryUnescape(r.Header.Get("X-NM-User")); who != "" {
			req.Arg += "\n— администратор " + who
		}
	}
	a.mu.Lock()
	// WPI (1.0.172): папка для wpi-list — только из настроек клиента, аргумент
	// из запроса не берём (его мог прислать кто угодно с правами «полный»)
	if req.Action == "wpi-list" {
		folder := ""
		if rec := a.agents[id]; rec != nil {
			if c := a.findClient(rec.ClientID); c != nil {
				folder = strings.TrimSpace(c.WPIFolder)
			}
		}
		if folder == "" {
			a.mu.Unlock()
			writeErr(w, 400, "укажите папку с программами в настройках клиента (страница клиента → «Программы»)")
			return
		}
		req.Arg = folder
	}
	// (1.0.68) со страницы агента сообщение уходит на любой компьютер — в том
	// числе на рабочие машины пользователей (просьба владельца); в рассылке
	// на весь клиент (message.go) по-прежнему только серверы
	var cl *CommandLog
	var err error
	if req.Action == "ps-as" {
		cl, _, err = a.queueLocked(id, req.Action, strings.TrimSpace(req.Arg), req.Cred)
	} else {
		cl, err = a.queueCommandLocked(id, req.Action, strings.TrimSpace(req.Arg))
	}
	interval := a.data.Settings.AgentInterval
	a.mu.Unlock()
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	a.requestAgentSave()
	writeJSON(w, map[string]interface{}{"command": cl, "waitSec": interval})
}

func (a *App) requestAgentSave() {
	select {
	case a.agentSave <- struct{}{}:
	default:
	}
}
