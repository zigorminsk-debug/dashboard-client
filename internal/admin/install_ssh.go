package admin

// SSH-установка агента на Linux-устройство сети (1.0.197): «⬇ Агент» для
// узлов, на которых скан увидел SSH (порт 22). Учётная запись (root или
// sudo) уходит главному агенту один раз — в команде install-agent-linux
// (install_ssh.go агента) — и нигде не сохраняется, как и для установки
// на Windows через WMI.

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/updater"
)

// minInstallAgentLinux: the first agent version that installs over SSH.
// Older main agents do not know the action — the panel explains it here.
const minInstallAgentLinux = "1.0.197"

func agentCanInstallLinux(ver string) bool {
	return ver != "" && (strings.HasPrefix(ver, "0.0.0") || !updater.Newer(minInstallAgentLinux, ver))
}

// agentKnowsSSH: the agent checks port 22 when it scans the network — the
// same version that installs over SSH (1.0.197). Older scans do not look at
// port 22: mergeLanLocked keeps what a newer scan has found.
func agentKnowsSSH(rec *AgentRec) bool {
	return rec != nil && rec.Report != nil && agentCanInstallLinux(rec.Report.AgentVersion)
}

// installLinuxMainLocked: the main agent of the client that understands
// install-agent-linux, or why there is none (a clone of installMainLocked
// with the SSH version gate).
func (a *App) installLinuxMainLocked(c *Client, target string) (*AgentRec, string) {
	var best *AgentRec
	why := "у клиента нет главного агента — назначьте его на вкладке «Агент мониторинга» (кнопка «Сделать главным»)"
	stale := agentStale(a.data.Settings)
	for _, r := range a.clientAgentsLocked(c.ID) {
		if r.RelayPort <= 0 || r.Source != "" || r.RelayID != "" {
			continue
		}
		switch {
		case r.Report == nil || time.Since(r.LastSeen) > stale:
			why = "главный агент " + r.Hostname + " не на связи"
			continue
		case !agentCanInstallLinux(r.Report.AgentVersion):
			why = fmt.Sprintf("главный агент %s версии %s ещё не умеет устанавливать агентов на Linux по SSH — нужна версия %s или новее (кнопка «Обновить агент» на его странице)", r.Hostname, r.Report.AgentVersion, minInstallAgentLinux)
			continue
		case !r.Report.CommandsEnabled:
			why = "на главном агенте " + r.Hostname + " запрещены удалённые команды (allowCommands=false или нет TLS) — включите «Разрешать удалённые команды на агентах» в Настройках → «Подключение агентов» (агент 1.0.49+ применит сам; раньше — в локальной консоли агента)"
			continue
		case r.Report.Relay == nil || !r.Report.Relay.Listening || r.Report.Relay.Fingerprint == "":
			why = "главный агент " + r.Hostname + " не принимает отчёты агентов сети (порт не открыт) — новый агент не сможет передать данные"
			continue
		}
		if best == nil || sameLan(r.Report.IPs, target) {
			best = r
		}
	}
	if best == nil {
		return nil, why
	}
	return best, ""
}

// installLinuxTargetLocked: как installTargetLocked, но выбирает главного
// агента, который умеет install-agent-linux.
func (a *App) installLinuxTargetLocked(c *Client, d *LanDevice) (*AgentRec, error) {
	if net.ParseIP(d.IP).To4() == nil {
		return nil, fmt.Errorf("у устройства нет IPv4-адреса")
	}
	if r := a.agentAtLocked(c.ID, d.IP, time.Now().Add(-agentStale(a.data.Settings))); r != nil {
		dom := ""
		if r.Report != nil && r.Report.Domain != "" {
			dom = " (домен " + r.Report.Domain + ")"
		}
		return nil, fmt.Errorf("на %s уже работает агент этого клиента: %s%s", d.IP, r.Hostname, dom)
	}
	for _, j := range a.installs {
		if j.ClientID == c.ID && j.Target == d.IP && time.Since(j.Created) < 20*time.Minute {
			if v := a.installViewLocked(c, j.ID); v != nil && v.Stage != "error" && v.Stage != "online" {
				return nil, fmt.Errorf("установка на %s уже выполняется", d.IP)
			}
		}
	}
	main, why := a.installLinuxMainLocked(c, d.IP)
	if main == nil {
		return nil, fmt.Errorf("%s", why)
	}
	if lanIPsHave(main.Report.IPs, d.IP) || main.RemoteAddr == d.IP {
		return nil, fmt.Errorf("это компьютер самого главного агента")
	}
	return main, nil
}

// startInstallLinuxLocked validates the request and queues the command.
func (a *App) startInstallLinuxLocked(c *Client, d *LanDevice, user, password string) (*installView, error) {
	user = strings.TrimSpace(user)
	if err := a.installLoginErr(user, password); err != nil {
		return nil, err
	}
	main, err := a.installLinuxTargetLocked(c, d)
	if err != nil {
		return nil, err
	}
	id := newID()
	arg, _ := json.Marshal(report.InstallTask{ID: id, Target: d.IP})
	cl, cmd, err := a.queueLocked(main.ID, "install-agent-linux", string(arg), &report.Credential{User: user, Password: password})
	if err != nil {
		return nil, err
	}
	a.pruneInstallsLocked()
	a.installs[id] = &installJob{ID: id, ClientID: c.ID, MainID: main.ID, CmdID: cl.ID, Target: d.IP, User: user, Linux: true, Created: cmd.Created}
	a.logLocked("info", c.ID, "SSH-установка агента на "+devTitle(d),
		fmt.Sprintf("Выполняет главный агент %s по SSH (учётная запись %s; пароль не сохраняется).", main.Hostname, user))
	return a.installViewLocked(c, id), nil
}

// startInstallBatchLinuxLocked — «Установить агента на выбранные» с выбором
// «Linux (SSH)»: один логин для всех выбранных серверов, по одной команде
// install-agent-linux на главного агента со списком его серверов (клон
// startInstallBatchLocked с SSH-проверками installLinuxTargetLocked).
func (a *App) startInstallBatchLinuxLocked(c *Client, devs []*LanDevice, user, password string) (*installBatchResult, error) {
	user = strings.TrimSpace(user)
	if err := a.installLoginErr(user, password); err != nil {
		return nil, err
	}
	if len(devs) == 0 {
		return nil, fmt.Errorf("не выбрано ни одного сервера")
	}
	if len(devs) > installBatchMax {
		return nil, fmt.Errorf("за один раз можно установить агента не больше чем на %d серверов", installBatchMax)
	}
	out := &installBatchResult{Started: []*installView{}, Skipped: []installSkip{}, Mains: []string{}}
	type group struct {
		main *AgentRec
		devs []*LanDevice
	}
	groups := map[string]*group{}
	var order []string
	seen := map[string]bool{}
	for _, d := range devs {
		if seen[d.IP] {
			continue
		}
		seen[d.IP] = true
		main, err := a.installLinuxTargetLocked(c, d)
		if err != nil {
			out.Skipped = append(out.Skipped, installSkip{IP: d.IP, Name: d.Name, Why: err.Error()})
			continue
		}
		g := groups[main.ID]
		if g == nil {
			g = &group{main: main}
			groups[main.ID] = g
			order = append(order, main.ID)
		}
		g.devs = append(g.devs, d)
	}
	a.pruneInstallsLocked()
	for _, mid := range order {
		g := groups[mid]
		task := report.InstallTask{}
		ids := make([]string, len(g.devs))
		for i, d := range g.devs {
			ids[i] = newID()
			task.Batch = append(task.Batch, report.InstallTarget{ID: ids[i], Target: d.IP})
		}
		arg, _ := json.Marshal(task)
		cl, cmd, err := a.queueLocked(g.main.ID, "install-agent-linux", string(arg), &report.Credential{User: user, Password: password})
		if err != nil {
			for _, d := range g.devs {
				out.Skipped = append(out.Skipped, installSkip{IP: d.IP, Name: d.Name, Why: err.Error()})
			}
			continue
		}
		names := make([]string, len(g.devs))
		for i, d := range g.devs {
			a.installs[ids[i]] = &installJob{ID: ids[i], ClientID: c.ID, MainID: g.main.ID, CmdID: cl.ID, Target: d.IP, User: user, Linux: true, Created: cmd.Created}
			names[i] = devTitle(d)
			if v := a.installViewLocked(c, ids[i]); v != nil {
				out.Started = append(out.Started, v)
			}
		}
		out.Mains = append(out.Mains, g.main.Hostname)
		a.logLocked("info", c.ID, fmt.Sprintf("SSH-установка агента на %d серверов", len(g.devs)),
			fmt.Sprintf("Выполняет главный агент %s по SSH (учётная запись %s; пароль не сохраняется): %s.", g.main.Hostname, user, trimRunes(strings.Join(names, ", "), 900)))
	}
	password = ""
	return out, nil
}
