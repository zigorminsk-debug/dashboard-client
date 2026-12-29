package admin

import (
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/updater"
)

// Remote installation of the agent (1.0.31, agent/install.go). On the
// «Устройства» tab of a client the administrator picks a found computer
// and types an administrator login of it once. Zentrix CSL queues one
// «install-agent» command for the main agent of the client network with the
// login attached (report.Command.Cred) and forgets it:
//
//   - the login is kept only in the in-memory PendingCommand until the main
//     agent takes it with its next report (over TLS — remote commands work only
//     with TLS) or the command expires (15 minutes); it is not written to the
//     agent records, the command log, the journal or the data file;
//   - only a full-rights user may do it (remoteForbidden: POST of a «view»
//     workstation is refused);
//   - the target must be a device found by the scan of this client's network.
//
// The progress comes back with the reports of the main agent
// (Report.Installs); «агент на связи» — a new agent reports from that address.
//
// Batch installation (1.0.40): the administrator ticks several computers and
// types one login (usually a domain administrator). For every main agent one
// «install-agent» command goes with the list (InstallTask.Batch) and the login
// attached once; the main agent installs at most 3 at a time. A main agent
// without Report.InstallBatch (older) gets the single-computer command only.

// minInstallAgent: the first agent version that installs other agents.
const minInstallAgent = "1.0.31"

// installJob: an installation started from this Zentrix CSL (in memory).
type installJob struct {
	ID       string
	ClientID string
	MainID   string
	CmdID    string
	Target   string
	User     string // shown in the progress; the password is never kept
	Auto     bool   // запущено автоустановкой (autoinstall.go), а не кнопкой
	Linux    bool   // по SSH на Linux (install_ssh.go), а не через WMI
	Light    bool   // лёгкая версия агента (только мониторинг, 1.0.295)
	Created  time.Time
}

// installView: the progress of an installation for the interface.
type installView struct {
	ID      string    `json:"id"`
	Target  string    `json:"target"`
	Stage   string    `json:"stage"` // queued, sent, download, copy, start, wait, installed, online, error
	Error   string    `json:"error,omitempty"`
	Hint    string    `json:"hint,omitempty"`
	At      time.Time `json:"at"`
	Main    string    `json:"main,omitempty"` // the main agent doing it
	User    string    `json:"user,omitempty"`
	Auto    bool      `json:"auto,omitempty"`    // автоустановка, а не ручная кнопка
	Light   bool      `json:"light,omitempty"`   // лёгкая версия агента (1.0.295)
	AgentID string    `json:"agentId,omitempty"` // the new agent when it is online
	Agent   string    `json:"agent,omitempty"`
}

const installJobKeep = 24 * time.Hour

func agentCanInstall(ver string) bool {
	return ver != "" && (strings.HasPrefix(ver, "0.0.0") || !updater.Newer(minInstallAgent, ver))
}

// installMainLocked: the main agent of the client that can install agents on
// the computers of its network, or why there is none.
func (a *App) installMainLocked(c *Client, target string) (*AgentRec, string) {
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
		case !agentCanInstall(r.Report.AgentVersion):
			why = fmt.Sprintf("главный агент %s версии %s ещё не умеет устанавливать агентов — нужна %s или новее (кнопка «Обновить агент» на его странице)", r.Hostname, r.Report.AgentVersion, minInstallAgent)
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

// sameLan: target is in a /24 of one of the addresses (a hint which main
// agent is closer when a client has several).
func sameLan(ips []string, target string) bool {
	t := net.ParseIP(target).To4()
	if t == nil {
		return false
	}
	for _, s := range ips {
		if ip := net.ParseIP(s).To4(); ip != nil && ip[0] == t[0] && ip[1] == t[1] && ip[2] == t[2] {
			return true
		}
	}
	return false
}

// agentAtLocked: an agent OF THIS CLIENT reporting from the address (directly
// or through a main agent) seen after since. Приватные адреса (10.x, 192.168.x,
// 172.16-31.x) повторяются в сетях разных клиентов: раньше матч шёл по всем
// агентам всех клиентов — установка на 10.0.1.1 блокировалась «уже работает
// агент» из ЧУЖОЙ сети, а установка чужого клиента помечалась «online».
// Личность агента привязана к машине по MachineID (agentid.go); здесь важна
// только принадлежность сети клиента: блокируют лишь агенты этого клиента.
func (a *App) agentAtLocked(clientID, ip string, since time.Time) *AgentRec {
	for _, r := range a.agents {
		if r.Source != "" || r.ClientID != clientID || r.LastSeen.Before(since) {
			continue
		}
		if r.RemoteAddr == ip {
			return r
		}
		if r.Report != nil {
			for _, x := range r.Report.IPs {
				if x == ip {
					return r
				}
			}
		}
	}
	return nil
}

// installLoginErr checks the settings and the login of an installation.
func (a *App) installLoginErr(user, password string) error {
	switch {
	case !a.data.Settings.AgentTLS:
		return fmt.Errorf("пароль передаётся главному агенту только по защищённому каналу — включите «Шифрование TLS» в Настройки → «Агенты на серверах клиентов»")
	case user == "" || password == "":
		return fmt.Errorf("укажите логин и пароль администратора этого компьютера")
	case len(user) > 256 || len(password) > 256 || strings.ContainsAny(user+password, "\r\n\x00"):
		return fmt.Errorf("недопустимые символы в логине или пароле")
	}
	return nil
}

// installTargetLocked checks one computer and picks the main agent for it.
func (a *App) installTargetLocked(c *Client, d *LanDevice) (*AgentRec, error) {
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
	main, why := a.installMainLocked(c, d.IP)
	if main == nil {
		return nil, fmt.Errorf("%s", why)
	}
	if lanIPsHave(main.Report.IPs, d.IP) || main.RemoteAddr == d.IP {
		return nil, fmt.Errorf("это компьютер самого главного агента")
	}
	return main, nil
}

// pruneInstallsLocked forgets the installations older than installJobKeep.
func (a *App) pruneInstallsLocked() {
	if a.installs == nil {
		a.installs = map[string]*installJob{}
	}
	for k, j := range a.installs {
		if time.Since(j.Created) > installJobKeep {
			delete(a.installs, k)
		}
	}
}

// installLightErr: главный агент не умеет ставить лёгкую версию (до 1.0.295
// поле InstallTask.Light он не знает и поставил бы полную) — отказ, а не
// молчаливая установка полной версии туда, где нужна только мониторинговая.
func installLightErr(main *AgentRec, light bool) error {
	if !light || main.Report.InstallLight {
		return nil
	}
	return fmt.Errorf("главный агент %s версии %s не умеет ставить лёгкую версию агента — обновите его («⬆ Обновить агент» на его странице) или установите лёгкую версию скриптом с вкладки «Агент мониторинга»", main.Hostname, main.Report.AgentVersion)
}

// startInstallLocked validates the request and queues the command; light —
// лёгкая версия агента (только мониторинг, 1.0.295).
func (a *App) startInstallLocked(c *Client, d *LanDevice, user, password string, light bool) (*installView, error) {
	user = strings.TrimSpace(user)
	if err := a.installLoginErr(user, password); err != nil {
		return nil, err
	}
	main, err := a.installTargetLocked(c, d)
	if err != nil {
		return nil, err
	}
	if err := installLightErr(main, light); err != nil {
		return nil, err
	}
	id := newID()
	arg, _ := json.Marshal(report.InstallTask{ID: id, Target: d.IP, Light: light})
	cl, cmd, err := a.queueLocked(main.ID, "install-agent", string(arg), &report.Credential{User: user, Password: password})
	if err != nil {
		return nil, err
	}
	a.pruneInstallsLocked()
	a.installs[id] = &installJob{ID: id, ClientID: c.ID, MainID: main.ID, CmdID: cl.ID, Target: d.IP, User: user, Light: light, Created: cmd.Created}
	a.logLocked("info", c.ID, "Удалённая установка "+lightWord(light)+" на "+devTitle(d),
		fmt.Sprintf("Выполняет главный агент %s (учётная запись %s; пароль не сохраняется).", main.Hostname, user))
	return a.installViewLocked(c, id), nil
}

// installBatchMax: computers in one batch request.
const installBatchMax = 50

// installSkip: a computer of a batch that was not queued, and why.
type installSkip struct {
	IP   string `json:"ip"`
	Name string `json:"name,omitempty"`
	Why  string `json:"why"`
}

// installBatchResult: the answer to a batch request.
type installBatchResult struct {
	Started []*installView `json:"started"`
	Skipped []installSkip  `json:"skipped"`
	Mains   []string       `json:"mains"` // the main agents that got a command
}

// startInstallBatchLocked queues the installation on several computers with
// one login: one command per main agent with the list of its computers.
func (a *App) startInstallBatchLocked(c *Client, devs []*LanDevice, user, password string, light bool) (*installBatchResult, error) {
	user = strings.TrimSpace(user)
	if err := a.installLoginErr(user, password); err != nil {
		return nil, err
	}
	if len(devs) == 0 {
		return nil, fmt.Errorf("не выбрано ни одного компьютера")
	}
	if len(devs) > installBatchMax {
		return nil, fmt.Errorf("за один раз можно установить агента не больше чем на %d компьютеров", installBatchMax)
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
		main, err := a.installTargetLocked(c, d)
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
		if !g.main.Report.InstallBatch && len(g.devs) > 1 {
			// an older main agent understands one computer per command
			why := fmt.Sprintf("главный агент %s версии %s устанавливает по одному компьютеру — он обновится сам (в течение получаса после выхода версии) или нажмите «⬆ Обновить агент» на его странице; пока можно ставить кнопкой «⬇ Агент» по одному",
				g.main.Hostname, g.main.Report.AgentVersion)
			for _, d := range g.devs {
				out.Skipped = append(out.Skipped, installSkip{IP: d.IP, Name: d.Name, Why: why})
			}
			continue
		}
		if err := installLightErr(g.main, light); err != nil {
			for _, d := range g.devs {
				out.Skipped = append(out.Skipped, installSkip{IP: d.IP, Name: d.Name, Why: err.Error()})
			}
			continue
		}
		task := report.InstallTask{Light: light}
		ids := make([]string, len(g.devs))
		for i, d := range g.devs {
			ids[i] = newID()
			if len(g.devs) == 1 && !g.main.Report.InstallBatch {
				task.ID, task.Target = ids[i], d.IP
			} else {
				task.Batch = append(task.Batch, report.InstallTarget{ID: ids[i], Target: d.IP})
			}
		}
		arg, _ := json.Marshal(task)
		cl, cmd, err := a.queueLocked(g.main.ID, "install-agent", string(arg), &report.Credential{User: user, Password: password})
		if err != nil {
			for _, d := range g.devs {
				out.Skipped = append(out.Skipped, installSkip{IP: d.IP, Name: d.Name, Why: err.Error()})
			}
			continue
		}
		names := make([]string, len(g.devs))
		for i, d := range g.devs {
			a.installs[ids[i]] = &installJob{ID: ids[i], ClientID: c.ID, MainID: g.main.ID, CmdID: cl.ID, Target: d.IP, User: user, Light: light, Created: cmd.Created}
			names[i] = devTitle(d)
			if v := a.installViewLocked(c, ids[i]); v != nil {
				out.Started = append(out.Started, v)
			}
		}
		out.Mains = append(out.Mains, g.main.Hostname)
		a.logLocked("info", c.ID, fmt.Sprintf("Удалённая установка %s на %d компьютеров", lightWord(light), len(g.devs)),
			fmt.Sprintf("Выполняет главный агент %s (учётная запись %s; пароль не сохраняется): %s.", g.main.Hostname, user, trimRunes(strings.Join(names, ", "), 900)))
	}
	password = ""
	return out, nil
}

// lightWord: «агента» или «лёгкой версии агента» — для журнала.
func lightWord(light bool) string {
	if light {
		return "лёгкой версии агента (только мониторинг)"
	}
	return "агента"
}

func lanIPsHave(ips []string, ip string) bool {
	for _, x := range ips {
		if x == ip {
			return true
		}
	}
	return false
}

func (a *App) installViewLocked(c *Client, id string) *installView {
	for _, v := range a.installViewsLocked(c) {
		if v.ID == id {
			return v
		}
	}
	return nil
}

// installViewsLocked: the installations of a client network — started here
// and the ones the main agents report (also after a restart of Zentrix CSL).
func (a *App) installViewsLocked(c *Client) []*installView {
	byID := map[string]*installView{}
	since := map[string]time.Time{}
	for _, j := range a.installs {
		if j.ClientID != c.ID || time.Since(j.Created) > installJobKeep {
			continue
		}
		v := &installView{ID: j.ID, Target: j.Target, Stage: "queued", At: j.Created, User: j.User, Auto: j.Auto, Light: j.Light}
		if m := a.agents[j.MainID]; m != nil {
			v.Main = m.Hostname
			for _, cl := range m.Commands {
				if cl.ID != j.CmdID {
					continue
				}
				switch cl.Status {
				case "sent":
					v.Stage = "sent"
				case "expired":
					v.Stage, v.Error = "error", "главный агент не забрал команду за 15 минут — он не на связи"
					v.Hint = "Пароль удалён вместе с командой. Когда главный агент выйдет на связь, запустите установку снова."
				case "done":
					v.Stage = "sent"
					if !cl.OK {
						v.Stage, v.Error = "error", strings.TrimPrefix(cl.Output, "Ошибка: ")
					}
				}
			}
		}
		byID[j.ID], since[j.ID] = v, j.Created
	}
	for _, m := range a.clientAgentsLocked(c.ID) {
		if m.Report == nil {
			continue
		}
		for _, s := range m.Report.Installs {
			v := byID[s.ID]
			if v == nil {
				v = &installView{ID: s.ID, Target: s.Target}
				byID[s.ID], since[s.ID] = v, s.At.Add(-20*time.Minute)
			}
			v.Stage, v.Error, v.Hint, v.At, v.Main = s.Stage, s.Error, s.Hint, s.At, m.Hostname
		}
	}
	out := []*installView{}
	for id, v := range byID {
		if v.Stage != "error" {
			if r := a.agentAtLocked(c.ID, v.Target, since[id]); r != nil {
				v.Stage, v.AgentID, v.Agent, v.Error, v.Hint = "online", r.ID, r.Hostname, "", ""
			} else if v.Stage == "installed" && time.Since(v.At) > 10*time.Minute {
				v.Stage = "error"
				if j := a.installs[id]; j != nil && j.Linux {
					v.Error = "установщик отработал, но новый агент не вышел на связь"
					v.Hint = "Проверьте на " + v.Target + " службу netmonitor-agent (journalctl -u netmonitor-agent) и что с неё открывается адрес главного агента по HTTPS; брандмауэр главного агента должен пропускать его порт для агентов сети."
				} else {
					v.Error = "установщик отработал, но новый агент не вышел на связь"
					v.Hint = "Проверьте на " + v.Target + " службу NetMonitorAgent и журнал %ProgramData%\\NetMonitorAgent\\agent.log; брандмауэр главного агента должен пропускать его порт для агентов сети."
				}
			}
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	return out
}

// agentKnowsSMB: the agent checks port 445 when it scans the network — the
// same agents that accept a batch installation (1.0.40).
func agentKnowsSMB(rec *AgentRec) bool {
	return rec != nil && rec.Report != nil && rec.Report.InstallBatch
}
