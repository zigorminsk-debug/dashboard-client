package admin

import (
	"fmt"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/updater"
)

// The main agent of a client network (1.0.29, agent/relay.go). The agents of
// the other computers report to it on the LAN and it passes the reports on
// with two headers: X-ZentrixCSL-Relay (its MachineID) and
// X-ZentrixCSL-Relay-Peer (the LAN address of the sender). The headers are
// believed only when they are consistent with what Zentrix CSL knows itself:
//
//   - the report carries the key of the main agent's client or the common
//     key (the main agent itself may use either: the common key when it was
//     installed with it and assigned to the client by hand, 1.0.30). Before
//     1.0.295 only the key the main agent itself uses counted — but the main
//     agent now lets both through (Reply.RelayKeys);
//   - the administrator made that agent the main one (RelayPort > 0);
//   - the request comes from the address the main agent itself reports from.
//
// Otherwise the headers are ignored and the report is taken as a direct one
// (anyone holding the key could set them; then they only lose the grouping).
// An agent with the common key behind a main agent is attached to the client
// of the main agent (it is in that client's network).

const relayHdr, relayPeerHdr = "X-ZentrixCSL-Relay", "X-ZentrixCSL-Relay-Peer"

// relayOfLocked returns the main agent a report came through and the LAN
// address of the sender ("" when the report is direct or not believable).
func (a *App) relayOfLocked(client *Client, global bool, remote, mid, peer string) (*AgentRec, string) {
	mid, peer = strings.TrimSpace(mid), strings.TrimSpace(peer)
	if (client == nil && !global) || mid == "" {
		return nil, ""
	}
	ip := net.ParseIP(peer)
	if ip == nil {
		return nil, ""
	}
	for _, r := range a.agents {
		sameKey := client != nil && r.ClientID == client.ID || global && r.ClientID != ""
		if sameKey && r.Source == "" && r.MachineID == mid && r.RelayPort > 0 && r.RemoteAddr == remote {
			return r, ip.String()
		}
	}
	return nil, ""
}

// relayKeysLocked: Reply.RelayKeys — the keys this main agent may let
// through: the key of its client and the common key (an agent with the
// common key behind it is attached to its client). Zentrix CSL checks the
// key of every forwarded report itself (handleReportVia).
func (a *App) relayKeysLocked(rec *AgentRec) []string {
	if rec.RelayPort <= 0 || rec.ClientID == "" || rec.Source != "" {
		return nil
	}
	var out []string
	if c := a.findClient(rec.ClientID); c != nil && c.AgentKey != "" {
		out = append(out, report.RelayKeyHash(c.AgentKey))
	}
	if k := a.data.Settings.AgentKey; k != "" {
		out = append(out, report.RelayKeyHash(k))
	}
	return out
}

// relayStateOf: the listener of a main agent from its last report.
func relayStateOf(r *AgentRec) *report.RelayState {
	if r.RelayPort <= 0 || r.Report == nil {
		return nil
	}
	return r.Report.Relay
}

// relayAlerts: a main agent that does not accept the agents behind it.
func (a *App) relayAlerts(rec *AgentRec, raise func(kind, sev, t, msg string)) {
	if rec.RelayPort <= 0 || rec.Report == nil {
		return
	}
	st := rec.Report.Relay
	switch {
	case st == nil && rec.Report.AgentVersion != "" && !strings.HasPrefix(rec.Report.AgentVersion, "0.0.0") && updater.Newer("1.0.29", rec.Report.AgentVersion):
		// a 1.0.29+ agent sends its listener with the report after the setting
		raise("relay", "warning", "не работает как главный агент",
			"Агент версии "+rec.Report.AgentVersion+" не умеет принимать отчёты других агентов. Обновите агента (кнопка «Обновить агент» на его странице), нужна версия 1.0.29 или новее.")
	case st != nil && (!st.Listening || st.Err != ""):
		why := st.Err
		if why == "" {
			why = "порт не открыт"
		}
		raise("relay", "warning", fmt.Sprintf("главный агент не принимает отчёты (порт %d)", st.Port),
			"Причина: "+why+". Агенты за ним не могут передать данные. Выберите другой порт на странице агента или освободите этот.")
	}
}

// apiAgentRelay: POST /api/agents/{id}/relay {port}: make the agent the main
// one of its network (port > 0) or not (0).
func (a *App) apiAgentRelay(w http.ResponseWriter, r *http.Request, id string) {
	var req struct {
		Port int `json:"port"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Port != 0 && (req.Port < 1024 || req.Port > 65535) {
		writeErr(w, 400, "порт должен быть от 1024 до 65535")
		return
	}
	a.mu.Lock()
	rec := a.agents[id]
	switch {
	case rec == nil || rec.Source != "":
		a.mu.Unlock()
		writeErr(w, 404, "агент не найден")
		return
	case req.Port > 0 && rec.ClientID == "":
		a.mu.Unlock()
		writeErr(w, 400, "сначала привяжите агента к клиенту: главный агент передаёт данные компьютеров сети этого клиента")
		return
	case req.Port > 0 && rec.RelayID != "":
		a.mu.Unlock()
		writeErr(w, 400, "этот агент сам передаёт данные через главного агента — цепочки не поддерживаются")
		return
	}
	old := rec.RelayPort
	rec.RelayPort = req.Port
	if req.Port > 0 {
		a.logLocked("info", rec.ClientID, a.agentTitle(rec)+": назначен главным агентом", fmt.Sprintf("Принимает отчёты агентов локальной сети на порту %d.", req.Port))
	} else if old > 0 {
		a.logLocked("info", rec.ClientID, a.agentTitle(rec)+": больше не главный агент", "Агенты, которые передавали данные через него, перестанут выходить на связь, пока их не перенастроят.")
		a.resolveLocked("agent:"+rec.ID+":relay", "", true)
	}
	select {
	case a.agentSave <- struct{}{}:
	default:
	}
	a.mu.Unlock()
	writeJSON(w, map[string]bool{"ok": true})
}

// relayOfflineWhy: an agent behind a main agent that is offline itself — the
// cause is most likely there (one critical alert instead of one per agent).
func (a *App) relayOfflineWhy(rec *AgentRec, limit time.Duration) (string, bool) {
	if rec.RelayID == "" {
		return "", false
	}
	m := a.agents[rec.RelayID]
	if m == nil {
		return "", false
	}
	if time.Since(m.LastSeen) > limit {
		return "Главный агент «" + m.Hostname + "», через которого он передаёт данные, тоже не на связи — скорее всего, причина в нём или в сети клиента.", true
	}
	if st := relayStateOf(m); st != nil {
		for _, p := range st.Peers {
			if p.IP == rec.RemoteAddr && p.LastErr != "" {
				return "Главный агент «" + m.Hostname + "» сообщает: " + p.LastErr, false
			}
		}
	}
	return "Данные идут через главного агента «" + m.Hostname + "» (он на связи): проверьте, что этот компьютер включён и видит главного агента по локальной сети.", false
}

// lanAddr: the first private address of a computer (the address the agents of
// its network reach the main agent at).
func lanAddr(ips []string) string {
	for _, s := range ips {
		if ip := net.ParseIP(s); ip != nil && ip.To4() != nil && ip.IsPrivate() {
			return ip.String()
		}
	}
	for _, s := range ips {
		if ip := net.ParseIP(s); ip != nil && ip.To4() != nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
			return ip.String()
		}
	}
	return ""
}

// relayAddrsLocked: the private IPv4 addresses of a main agent, the address
// of the client's LAN first (1.0.41): the subnet with the most devices found
// by the network scan of the client and computers reporting through it; VPN
// adapters last. Before, the first private address was taken — on a server
// with «10.254.100.250, 192.168.1.254» the agents of 192.168.1.x got the
// address of another network.
func (a *App) relayAddrsLocked(r *AgentRec) []string {
	ips := lanAddrs(r.Report.IPs)
	if len(ips) < 2 {
		return ips
	}
	var nets []report.NetProfile
	var peers []report.RelayPeer
	if st := r.Report.Relay; st != nil {
		nets, peers = st.Nets, st.Peers
	}
	vpn := map[string]bool{}
	for _, v := range r.Report.VPNs {
		vpn[v.IP] = true
	}
	var devs []string
	if ls := a.lan[r.ClientID]; ls != nil && r.ClientID != "" {
		for _, d := range ls.Devices {
			devs = append(devs, d.IP)
		}
	}
	score := map[string]int{}
	for _, ip := range ips {
		if vpn[ip] {
			score[ip] = -1
			continue
		}
		sub := subnetOf(ip, nets)
		for _, d := range devs {
			if x := net.ParseIP(d); x != nil && sub.Contains(x) && d != ip {
				score[ip]++
			}
		}
		for _, p := range peers {
			if x := net.ParseIP(p.IP); x != nil && sub.Contains(x) {
				score[ip] += 5 // a computer already reports through this network
			}
		}
	}
	sort.SliceStable(ips, func(i, j int) bool { return score[ips[i]] > score[ips[j]] })
	return ips
}

// subnetOf: the network of an address — the prefix the agent reported for
// its adapter, else /24.
func subnetOf(ip string, nets []report.NetProfile) *net.IPNet {
	for _, n := range nets {
		for _, c := range n.Addrs {
			if x, sub, err := net.ParseCIDR(c); err == nil && x.String() == ip {
				if ones, _ := sub.Mask.Size(); ones >= 8 {
					return sub
				}
			}
		}
	}
	_, sub, _ := net.ParseCIDR(ip + "/24")
	if sub == nil {
		_, sub, _ = net.ParseCIDR("0.0.0.0/32")
	}
	return sub
}

// relayNetHint: a network of a main agent where the computers cannot reach
// it — the Windows network profile «Public»: the firewall rule of the agent
// works in the «Domain» and «Private» profiles only.
type relayNetHint struct {
	Alias  string `json:"alias"`
	Addr   string `json:"addr"`   // 192.168.1.254
	Subnet string `json:"subnet"` // 192.168.1.0/24
	Cmd    string `json:"cmd"`    // netsh: allow the port for this subnet
	Alt    string `json:"alt,omitempty"`
}

var safeAlias = regexp.MustCompile(`^[\p{L}\p{N} ._()#-]{1,64}$`)

// relayNetHints: the «Public» networks of a main agent with private
// addresses. A network through which computers already report is skipped:
// the port was opened there by hand (an own firewall rule).
func relayNetHints(st *report.RelayState) []relayNetHint {
	out := []relayNetHint{}
	if st == nil || st.Port <= 0 {
		return out
	}
	for _, n := range st.Nets {
		if !strings.EqualFold(n.Category, "Public") {
			continue
		}
		for _, c := range n.Addrs {
			ip, sub, err := net.ParseCIDR(c)
			if err != nil || ip.To4() == nil || !ip.IsPrivate() {
				continue
			}
			used := false
			for _, p := range st.Peers {
				if x := net.ParseIP(p.IP); x != nil && sub.Contains(x) {
					used = true
				}
			}
			if used {
				continue
			}
			h := relayNetHint{Alias: n.Alias, Addr: ip.String(), Subnet: sub.String(),
				Cmd: fmt.Sprintf(`netsh advfirewall firewall add rule name="Zentrix CSL Agent - LAN %s" dir=in action=allow protocol=TCP localport=%d remoteip=%s profile=any`, sub.String(), st.Port, sub.String())}
			if safeAlias.MatchString(n.Alias) {
				h.Alt = fmt.Sprintf(`Set-NetConnectionProfile -InterfaceAlias "%s" -NetworkCategory Private`, n.Alias)
			}
			out = append(out, h)
		}
	}
	return out
}

// lanAddrs: all private IPv4 addresses of a computer (a server with several
// networks — the administrator picks the one of the client LAN).
func lanAddrs(ips []string) []string {
	out := []string{}
	for _, s := range ips {
		if ip := net.ParseIP(s); ip != nil && ip.To4() != nil && ip.IsPrivate() {
			out = append(out, ip.String())
		}
	}
	return out
}
