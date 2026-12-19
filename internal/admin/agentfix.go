package admin

import (
	"net/http"
	"sort"
	"strings"
	"time"
)

// AgentFix is a suggestion shown on a «через агента» host whose client has no
// working agent (1.0.14): an agent that is online but attached to no client
// (installed with the common key) or to another client, and that looks like
// it is in this client's network. The card shows the button «Привязать».
type AgentFix struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Client string `json:"client,omitempty"` // current client name ("" = не назначен)
	To     string `json:"to"`               // the client of the host: assign the agent here
	Why    string `json:"why"`              // why we think it is this network
}

// AgentAlt: a host checked «через агента» whose agent (pinned by name, or
// the only one) is offline while ANOTHER agent of the same client is online
// (1.0.54). The card shows the button «Проверять через …» — e.g. the check
// was pinned to a workstation that is switched off at night, while the main
// server-agent of the client is always on.
type AgentAlt struct {
	ID   string `json:"id"`            // agent to check through
	Name string `json:"name"`          // its hostname
	Why  string `json:"why,omitempty"` // shown in the tooltip
}

// agentAltLocked: an online agent of client c other than ag (the one that is
// offline); the same client means the same network, so checking through it
// is meaningful. Returns the suggestion and the line for LastError.
func (a *App) agentAltLocked(c *Client, ag *AgentRec, now time.Time, s Settings) (*AgentAlt, string) {
	var best *AgentRec
	for _, r := range a.clientAgentsLocked(c.ID) {
		if (ag != nil && r == ag) || now.Sub(r.LastSeen) >= agentStale(s) {
			continue
		}
		if best == nil {
			best = r
		}
	}
	if best == nil {
		return nil, ""
	}
	instead := ""
	if ag != nil {
		instead = " вместо " + ag.Hostname
	}
	return &AgentAlt{ID: best.ID, Name: best.Hostname,
			Why: "Агент " + best.Hostname + " этого клиента на связи и может проверять узел" + instead + ". Кнопка закрепит его за узлом (вернуть прежнего — в настройках узла, «Какой агент проверяет»)."},
		"проверять может агент " + best.Hostname + " (на связи" + instead + ") — нажмите «Проверять через " + best.Hostname + "»"
}

// apiHostAgent switches the agent that checks a «через агента» host — the
// «Проверять через …» button on the host card (st.agentAlt). An empty
// agentId clears the pin: any agent of the client checks it.
func (a *App) apiHostAgent(w http.ResponseWriter, r *http.Request, hostID string) {
	if r.Header.Get("X-NM-Role") == "view" {
		writeErr(w, 403, "недостаточно прав")
		return
	}
	var req struct {
		AgentID string `json:"agentId"`
	}
	readJSON(r, &req)
	a.mu.Lock()
	defer a.mu.Unlock()
	var h *Host
	for _, c := range a.data.Clients {
		for _, hh := range c.Hosts {
			if hh.ID == hostID {
				h = hh
				break
			}
		}
		if h != nil {
			break
		}
	}
	if h == nil {
		writeErr(w, 404, "узел не найден")
		return
	}
	if h.Conn != "agent" {
		writeErr(w, 400, "узел проверяется не через агента")
		return
	}
	name := ""
	if req.AgentID != "" {
		ag, ok := a.agents[req.AgentID]
		if !ok {
			writeErr(w, 404, "агент не найден")
			return
		}
		name = ag.Hostname
	}
	h.Agent = name
	saveData(a.dir, a.data)
	if st := a.status[h.ID]; st != nil {
		st.LastError = ""
		st.agentNext = time.Time{} // check again right away
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// agentOwnAddrs: the addresses of the agent's computer (adapters, Radmin, VPNs).
func agentOwnAddrs(r *AgentRec) map[string]bool {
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
	return own
}

func sameSubnet24(a, b string) bool {
	i, j := strings.LastIndexByte(a, '.'), strings.LastIndexByte(b, '.')
	return i > 0 && j > 0 && strings.Count(a, ".") == 3 && a[:i] == b[:j]
}

// agentFixLocked looks for an online agent outside client c that should
// probably check host h. Unassigned agents are suggested on a weaker match
// (same /24 or the only unassigned agent); agents of another client only
// when they own the host address or carry the host name (private networks
// like 10.0.1.0/24 repeat across clients).
func (a *App) agentFixLocked(c *Client, h *Host, now time.Time, s Settings) (*AgentFix, string) {
	addr := hostKey(h.Address)
	name := strings.ToLower(strings.TrimSpace(h.Name))
	type cand struct {
		r     *AgentRec
		score int
		why   string
	}
	var cands []cand
	var unassigned []string
	for _, r := range a.agents {
		if r.isVirtual() || r.ClientID == c.ID || now.Sub(r.LastSeen) >= agentStale(s) {
			continue
		}
		if a.namesakeInLocked(r, c.ID) != nil {
			// the client has its own server with this name: an agent of the
			// same name elsewhere is a namesake (a server of another client
			// in a look-alike network), not this client's server
			continue
		}
		free := r.ClientID == "" || a.findClient(r.ClientID) == nil // a deleted client counts as none
		own := agentOwnAddrs(r)
		hn := strings.ToLower(r.Hostname)
		score, why := 0, ""
		switch {
		case addr != "" && own[addr]:
			score, why = 3, "у сервера "+r.Hostname+" есть адрес "+h.Address
		case hn != "" && (hn == name || hn == addr || strings.Contains(name, hn)):
			score, why = 2, "имя сервера совпадает с именем узла"
		case free:
			for ip := range own {
				if addr != "" && sameSubnet24(ip, addr) {
					score, why = 1, "сервер "+r.Hostname+" в той же сети ("+ip+")"
					break
				}
			}
		}
		if free {
			unassigned = append(unassigned, r.Hostname)
		} else if score < 2 {
			continue
		}
		if score > 0 {
			cands = append(cands, cand{r, score, why})
		}
	}
	sort.Strings(unassigned)
	if len(cands) == 0 && len(unassigned) == 1 {
		for _, r := range a.agents {
			if (r.ClientID == "" || a.findClient(r.ClientID) == nil) && r.ClientID != c.ID && !r.isVirtual() && r.Hostname == unassigned[0] && now.Sub(r.LastSeen) < agentStale(s) && a.namesakeInLocked(r, c.ID) == nil {
				cands = append(cands, cand{r, 0, "это единственный неназначенный агент на связи"})
			}
		}
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].score != cands[j].score {
			return cands[i].score > cands[j].score
		}
		return cands[i].r.LastSeen.After(cands[j].r.LastSeen)
	})
	if len(cands) > 0 {
		r := cands[0].r
		fix := &AgentFix{ID: r.ID, Name: r.Hostname, Why: cands[0].why, To: c.ID}
		if oc := a.findClient(r.ClientID); oc != nil {
			fix.Client = oc.Name
			return fix, "агент " + r.Hostname + " на связи, но привязан к клиенту «" + oc.Name + "» (" + fix.Why + ") — перенесите его к этому клиенту"
		}
		return fix, "агент " + r.Hostname + " на связи, но не привязан ни к одному клиенту — он установлен с общим ключом (" + fix.Why + "). Нажмите «Привязать» или назначьте клиента на странице «Агенты»"
	}
	if len(unassigned) > 0 {
		return nil, "на связи неназначенные агенты: " + strings.Join(unassigned, ", ") + " — привяжите нужный к этому клиенту на странице «Агенты»"
	}
	// rejected reports from the last day (wrong key etc.)
	var rej []string
	for _, r := range a.rejectedListLocked(now) {
		who := r.Host
		if who == "" {
			who = r.IP
		}
		rej = append(rej, who+" ("+r.IP+"): "+r.Reason)
		if len(rej) == 3 {
			break
		}
	}
	if len(rej) > 0 {
		return nil, "Zentrix CSL отклоняет отчёты агентов: " + strings.Join(rej, "; ") + ". Проверьте ключ на сервере: NetMonitorAgent.exe config --key КЛЮЧ (ключ — вкладка «Агент мониторинга» этого клиента)"
	}
	return nil, "отчёты от агентов этого клиента не приходят. На сервере выполните NetMonitorAgent.exe status от имени администратора: строки «Сервер», «Ключ», «Связь» и «Ошибка» покажут причину (адрес Zentrix CSL, ключ, порт 8766, VPN)"
}

// autoAssignLocked attaches an agent that belongs to no client (installed with
// the common key, or its client was deleted) to the client that has a
// monitored host with one of the agent's own addresses (1.0.14). The owner
// expected «IP агента указал в узле» to be enough. Only an unambiguous match
// is used: if hosts of several clients carry the address (10.0.1.1 repeats
// across offices), nothing is done and the card offers the button instead.
// An agent the admin unassigned by hand (NoAutoAssign) is left alone.
func (a *App) autoAssignLocked(rec *AgentRec) *Client {
	if rec.isVirtual() || rec.NoAutoAssign || (rec.ClientID != "" && a.findClient(rec.ClientID) != nil) {
		return nil
	}
	own := agentOwnAddrs(rec)
	if len(own) == 0 {
		return nil
	}
	var found *Client
	var host *Host
	for _, c := range a.data.Clients {
		for _, h := range c.Hosts {
			if h.Kind == "router" {
				continue
			}
			if own[hostKey(h.Address)] || own[hostKey(h.VPNIP)] || own[hostKey(h.RadminIP)] {
				if found != nil && found != c {
					return nil // ambiguous
				}
				found, host = c, h
			}
		}
	}
	if found == nil {
		return nil
	}
	if ns := a.namesakeInLocked(rec, found.ID); ns != nil {
		// the client already has a server with this name — another computer:
		// most likely a server of another client with the same name and the
		// same private address (192.168.1.10 repeats across offices)
		if !rec.namesakeLogged {
			rec.namesakeLogged = true
			a.logLocked("warning", "", "Агент "+rec.Hostname+" ("+rec.RemoteAddr+") не привязан к клиенту «"+found.Name+"» автоматически",
				"Его адрес совпадает с узлом «"+host.Name+"» ("+strings.TrimSpace(host.Address)+"), но у клиента уже есть другой сервер "+ns.Hostname+
					" ("+ns.RemoteAddr+"). Похоже, это одноимённый сервер другого клиента. Назначьте клиента вручную на странице «Агенты».")
		}
		return nil
	}
	rec.ClientID = found.ID
	for _, al := range a.alerts {
		if al.AgentID == rec.ID {
			al.ClientID = found.ID
		}
	}
	a.logLocked("info", found.ID, "Агент "+rec.Hostname+" привязан к клиенту «"+found.Name+"» автоматически",
		"У компьютера агента есть адрес узла «"+host.Name+"» ("+strings.TrimSpace(host.Address)+"). Агент установлен с общим ключом; отвязать — страница «Агенты», колонка «Клиент».")
	return found
}

// namesakeInLocked returns another computer with the same name as rec among
// the agents of client clientID (records with different MachineIDs, or any
// other record when the computers cannot be told apart).
func (a *App) namesakeInLocked(rec *AgentRec, clientID string) *AgentRec {
	for _, o := range a.agents {
		if o == rec || o.ClientID != clientID || o.isVirtual() || !strings.EqualFold(o.Hostname, rec.Hostname) {
			continue
		}
		if sameComputer(o, rec) || time.Since(o.LastSeen) > 7*24*time.Hour {
			continue // the same computer reinstalled, or a long-dead record
		}
		return o
	}
	return nil
}

// sameComputer: the same MachineID, or the same SMBIOS UUID (Windows was
// reinstalled: a new MachineGuid, the same hardware).
func sameComputer(x, y *AgentRec) bool {
	if x.MachineID != "" && x.MachineID == y.MachineID {
		return true
	}
	hw := func(r *AgentRec) string {
		if r.Report == nil {
			return ""
		}
		return strings.ToLower(strings.TrimSpace(r.Report.HardwareUUID))
	}
	return hw(x) != "" && hw(x) == hw(y)
}
