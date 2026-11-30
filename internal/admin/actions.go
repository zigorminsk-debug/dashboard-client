package admin

import (
	"fmt"
	"net"
	"net/http"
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

func (a *App) apiAction(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Host   string `json:"host"`
		Action string `json:"action"` // rdp, web, winbox, rdpfile
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	a.mu.RLock()
	c, h := a.findHostLocked(req.Host)
	if h == nil {
		a.mu.RUnlock()
		writeErr(w, 404, "узел не найден")
		return
	}
	hc := *h
	addr := a.hostTargetLocked(h)
	cname := c.Name
	winbox := a.data.Settings.WinboxPath
	a.mu.RUnlock()
	if addr == "" {
		writeErr(w, 400, "у узла не указан адрес")
		return
	}
	switch req.Action {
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
		if req.Action == "rdpfile" {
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
	"service-restart": "Перезапуск службы",
	"service-start":   "Запуск службы",
	"service-stop":    "Остановка службы",
	"clean-temp":      "Очистка временных файлов",
	"reboot":          "Перезагрузка сервера (через 2 минуты)",
	"reboot-cancel":   "Отмена перезагрузки",
	"flush-dns":       "Сброс кэша DNS",
	"refresh":         "Обновление данных",
	"update-agent":    "Обновление агента",
}

var cmdServiceRe = regexp.MustCompile(`^[A-Za-z0-9_.$@ -]{1,80}$`)

// queueCommand adds a command for an agent.
func (a *App) queueCommandLocked(agentID, action, arg string) (*CommandLog, error) {
	rec := a.agents[agentID]
	if rec == nil {
		return nil, fmt.Errorf("агент не найден")
	}
	if rec.isVirtual() {
		return nil, fmt.Errorf("данные этого сервера получены не от агента NetMonitor (Zabbix-агент или опрос оборудования) — удалённые команды доступны только с агентом NetMonitor")
	}
	title, ok := allowedCommands[action]
	if !ok {
		return nil, fmt.Errorf("недопустимая команда")
	}
	if strings.HasPrefix(action, "service-") && !cmdServiceRe.MatchString(arg) {
		return nil, fmt.Errorf("неверное имя службы")
	}
	if rec.Report != nil && !rec.Report.CommandsEnabled {
		return nil, fmt.Errorf("удалённые команды не поддерживаются или запрещены на этом сервере (нужен агент 1.0.3+ и TLS)")
	}
	if action == "update-agent" && rec.Report != nil && !agentCanUpdateCmd(rec.Report.AgentVersion) {
		return nil, fmt.Errorf("агент %s ещё не умеет обновляться по команде (это появилось в 1.0.12). Он обновится сам: через 2 минуты после запуска службы и затем каждые 6 часов — перезапустите службу NetMonitorAgent на сервере или переустановите агент", rec.Report.AgentVersion)
	}
	cmd := &PendingCommand{Command: report.Command{ID: newID(), Action: action, Arg: arg}, AgentID: agentID, Created: time.Now()}
	a.commands = append(a.commands, cmd)
	cl := &CommandLog{ID: cmd.ID, Action: action, Arg: arg, Created: cmd.Created, Status: "pending"}
	rec.Commands = append(rec.Commands, cl)
	if len(rec.Commands) > 50 {
		rec.Commands = rec.Commands[len(rec.Commands)-50:]
	}
	desc := title
	if arg != "" {
		desc += ": " + arg
	}
	a.logLocked("info", rec.ClientID, "Команда агенту "+rec.Hostname, desc)
	return cl, nil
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
		state := "выполнена"
		if !r.OK {
			state = "ОШИБКА"
		}
		a.logLocked("info", rec.ClientID, fmt.Sprintf("Команда %s на %s %s", allowedCommands[r.Action], rec.Hostname, state), trimRunes(r.Output, 300))
	}
}

// minUpdateCmd is the first agent version that runs "update-agent".
const minUpdateCmd = "1.0.12"

func agentCanUpdateCmd(ver string) bool {
	return ver != "" && !updater.Newer(minUpdateCmd, ver)
}

// agentOutdated: the agent is older than this NetMonitor (agents and
// NetMonitor are released together, so this is the version to update to).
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
		Target  string   `json:"target"`
	}{Queued: []string{}, Old: []string{}, NoCmd: []string{}, Offline: []string{}, Target: version.Version}
	a.mu.Lock()
	stale := agentStale(a.data.Settings)
	for _, rec := range a.agents {
		if rec.isVirtual() || rec.Report == nil || !agentOutdated(rec.Report.AgentVersion) {
			continue
		}
		name := rec.Hostname + " (" + rec.Report.AgentVersion + ")"
		switch {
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
	for _, l := range [][]string{out.Queued, out.Old, out.NoCmd, out.Offline} {
		sort.Strings(l)
	}
	writeJSON(w, out)
}

func (a *App) apiAgentCommand(w http.ResponseWriter, r *http.Request, id string) {
	var req struct {
		Action string `json:"action"`
		Arg    string `json:"arg"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	a.mu.Lock()
	cl, err := a.queueCommandLocked(id, req.Action, strings.TrimSpace(req.Arg))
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
