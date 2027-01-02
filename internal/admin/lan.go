package admin

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/devmon"
	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Local network of a client: devices checked by the client's agent
// (conn "agent") and the inventory of devices found by its network scans.

const defaultLanScanMin = 60

// agentStale is how long an agent may stay silent before its local network
// checks are considered unknown.
func agentStale(s Settings) time.Duration {
	d := 3 * time.Duration(s.AgentInterval) * time.Second
	if d < 3*time.Minute {
		d = 3 * time.Minute
	}
	return d
}

// LanDevice is a device found in a client's network.
type LanDevice struct {
	Key       string    `json:"key"` // MAC or "ip:<address>"
	IP        string    `json:"ip"`
	MAC       string    `json:"mac,omitempty"`
	Name      string    `json:"name,omitempty"`
	Vendor    string    `json:"vendor,omitempty"`
	Agent     string    `json:"agent,omitempty"`
	FirstSeen time.Time `json:"firstSeen"`
	LastSeen  time.Time `json:"lastSeen"`
	Ms        float64   `json:"ms,omitempty"`
	Zabbix    bool      `json:"zabbix,omitempty"`    // a Zabbix agent answers on TCP 10050
	HW        string    `json:"hw,omitempty"`        // "esxi" / "redfish": ESXi or iDRAC/iLO (hw.Discover)
	HWProduct string    `json:"hwProduct,omitempty"` // "VMware ESXi 7.0.3 …", "Dell iDRAC (Redfish 1.11)"
	SMB       bool      `json:"smb,omitempty"`       // Windows file sharing (TCP 445) answers: remote install possible
	SSH       bool      `json:"ssh,omitempty"`       // an SSH server answers on TCP 22: a Linux install is possible
	// SNMP: "ups" / "printer" answering SNMP «public» (devmon.Identify)
	SNMP        string `json:"snmp,omitempty"`
	SNMPProduct string `json:"snmpProduct,omitempty"` // "APC Smart-UPS 1500", "HP LaserJet MFP M428fdn"
	New         bool   `json:"new,omitempty"`         // appeared after the first scan, not yet reviewed
	Note        string `json:"note,omitempty"`        // administrator's note
	// SeenBy: IDs of the agents whose scans found the device (1.0.25). When an
	// agent leaves the client, the devices only it saw leave with it.
	SeenBy []string `json:"seenBy,omitempty"`
	// Orphan: found before 1.0.25 (no SeenBy) by an agent that has left the
	// client; removed unless another agent of the client sees it (lanOrphanTTL).
	Orphan *time.Time `json:"orphan,omitempty"`
}

// LanState is the device inventory of one client.
type LanState struct {
	Devices  []*LanDevice `json:"devices"`
	Scans    int          `json:"scans"`
	LastScan time.Time    `json:"lastScan"`
	Nets     []string     `json:"nets,omitempty"`
	// AgentNets: the networks each agent of the client scans (1.0.25) —
	// devices outside all of them are leftovers of another network
	AgentNets map[string][]string `json:"agentNets,omitempty"`
}

func (a *App) loadLan() {
	b, err := os.ReadFile(filepath.Join(a.dir, "lan.json"))
	if err != nil {
		return
	}
	m := map[string]*LanState{}
	if json.Unmarshal(b, &m) == nil {
		a.lan = m
	}
}

// lanJSONLocked encodes the inventory (caller holds a.mu at least for reading).
func (a *App) lanJSONLocked() ([]byte, error) { return json.Marshal(a.lan) }

func (a *App) saveLan() {
	a.mu.RLock()
	b, err := a.lanJSONLocked()
	a.mu.RUnlock()
	if err == nil {
		writeFileAtomic(filepath.Join(a.dir, "lan.json"), b)
	}
}

// clientAgentsLocked returns the agents of a client, most recently seen first.
func (a *App) clientAgentsLocked(clientID string) []*AgentRec {
	var out []*AgentRec
	for _, r := range a.agents {
		if r.ClientID == clientID && !r.isVirtual() {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out
}

// probeAgentLocked returns the agent that checks a local network host: the
// agent named in the host settings, otherwise the first online agent of the
// client in alphabetical order (stable choice).
func (a *App) probeAgentLocked(c *Client, h *Host, s Settings, now time.Time) (*AgentRec, bool) {
	agents := a.clientAgentsLocked(c.ID)
	online := func(r *AgentRec) bool { return now.Sub(r.LastSeen) < agentStale(s) }
	if name := strings.TrimSpace(h.Agent); name != "" {
		for _, r := range agents {
			if strings.EqualFold(r.Hostname, name) {
				return r, online(r)
			}
		}
		return nil, false
	}
	var best *AgentRec
	for _, r := range agents {
		if online(r) && (best == nil || strings.ToLower(r.Hostname) < strings.ToLower(best.Hostname)) {
			best = r
		}
	}
	if best != nil {
		return best, true
	}
	if len(agents) > 0 {
		return agents[0], false
	}
	return nil, false
}

// probesForLocked lists the local network checks for an agent.
func (a *App) probesForLocked(c *Client, rec *AgentRec, s Settings, now time.Time) []report.Probe {
	out := []report.Probe{}
	paused := c.IsPaused(now)
	for _, h := range c.Hosts {
		if h.Conn != "agent" || !h.Enabled || paused || strings.TrimSpace(h.Address) == "" {
			continue
		}
		if r, _ := a.probeAgentLocked(c, h, s, now); r == nil || r.ID != rec.ID {
			continue // checked by another agent of the client
		}
		interval := h.Interval
		if interval <= 0 {
			interval = s.DefaultInterval
		}
		timeout := h.Timeout
		if timeout <= 0 {
			timeout = s.DefaultTimeout
		}
		pr := report.Probe{ID: h.ID, Address: strings.TrimSpace(h.Address), Ping: h.Ping,
			Ports: parsePorts(h.TCPPorts), HTTPURL: strings.TrimSpace(h.HTTPURL), Interval: interval, Timeout: timeout}
		if h.Zabbix {
			pr.Zabbix = &report.ZabbixProbe{Address: zabbixAddr(h), Watch: watchedServices(c), Every: zabbixEvery(h, s)}
		}
		// SNMP community is a credential: never send it to an agent over
		// an unpinned / non-TLS channel.
		if s.AgentTLS { pr.SNMP = devProbe(h) }
		if h.HW && s.AgentTLS && h.Login != "" {
			// the login and password travel only over TLS with the pinned
			// certificate (the agent checks that too)
			pr.HW = &report.HWProbe{Kind: hwKind(h), Address: hwAddr(h), Port: h.HWPort, User: h.Login, Password: h.Password,
				Pin: a.hwPinLocked(c, h), Every: hwEvery(h)}
		}
		out = append(out, pr)
	}
	return out
}

// applyProbeResultsLocked applies the agent's results to the hosts.
func (a *App) applyProbeResultsLocked(c *Client, rec *AgentRec, results []report.ProbeResult, s Settings, now time.Time) {
	byID := map[string]*Host{}
	for _, h := range c.Hosts {
		if h.Conn == "agent" {
			byID[h.ID] = h
		}
	}
	for _, r := range results {
		h := byID[r.ID]
		if h == nil || !h.Enabled {
			continue
		}
		if ag, _ := a.probeAgentLocked(c, h, s, now); ag != nil && ag.ID != rec.ID {
			continue // another agent is responsible for this device
		}
		st := a.status[h.ID]
		if st == nil || c.IsPaused(now) || !r.At.After(st.lastProbe) {
			continue
		}
		st.lastProbe = r.At
		st.agentNext = now.Add(agentStale(s))
		res := checkResult{ok: r.OK, ms: r.Ms, via: "agent", label: "агент " + rec.Hostname, err: r.Error}
		for _, ch := range r.Checks {
			res.checks = append(res.checks, ch)
		}
		if !r.OK {
			if res.err == "" {
				res.err = "нет ответа"
			}
			res.err = "агент " + rec.Hostname + " (" + h.Address + "): " + res.err
			// the agent confirms failures itself; continue its count
			if r.Fails > 1 && st.Fails < r.Fails-1 {
				st.Fails = r.Fails - 1
			}
		}
		a.applyCheckLocked(c, *h, res, s, now, true, false)
		if h.Zabbix && (r.Zabbix != nil || r.ZabbixErr != "") {
			a.applyZabbixLocked(c, h, r.Zabbix, r.ZabbixErr, rec.Hostname, now)
		}
		if h.HW && (r.HW != nil || r.HWErr != "") {
			a.applyHWLocked(c, h, r.HW, r.HWErr, rec.Hostname, now)
		}
		if devKind(h) != "" && (r.UPS != nil || r.Printer != nil || r.SNMPErr != "") {
			a.applyDevLocked(c, h, r.UPS, r.Printer, r.SNMPErr, "агент "+rec.Hostname, now)
		}
		if h.SNMP && devKind(h) == "" && (r.SNMPNetwork != nil || r.SNMPErr != "") {
			a.applyAgentNetworkSNMPLocked(c, h, r.SNMPNetwork, r.SNMPErr, rec.Hostname, s, now)
		}
	}
}

// agentHostTickLocked marks local network hosts as unknown when their agent
// stops reporting (no alert: the agent itself raises "agent offline").
func (a *App) agentHostTickLocked(c *Client, h *Host, st *HostStatus, now time.Time, s Settings) {
	if now.Before(st.agentNext) {
		return
	}
	st.agentNext = now.Add(15 * time.Second)
	ag, online := a.probeAgentLocked(c, h, s, now)
	st.AgentFix = nil
	st.AgentAlt = nil
	a.hwAgentHintLocked(h, st, ag, now, s)
	if online && now.Sub(st.lastProbe) < agentStale(s)+time.Duration(maxInt(h.Interval, s.DefaultInterval))*time.Second {
		return
	}
	switch {
	case ag == nil && strings.TrimSpace(h.Agent) != "":
		st.LastError = "агент «" + h.Agent + "» не найден — проверьте имя сервера в настройках узла"
		if alt, hint := a.agentAltLocked(c, nil, now, s); alt != nil {
			st.AgentAlt = alt
			st.LastError += ". " + hint
		}
	case ag == nil:
		st.LastError = "у клиента нет агента"
		fix, hint := a.agentFixLocked(c, h, now, s)
		st.AgentFix = fix
		st.LastError += ": " + hint
	case !online:
		st.LastError = "агент " + ag.Hostname + " не на связи с " + ag.LastSeen.Local().Format("02.01 15:04") + " — устройство проверить невозможно"
		if hint := a.sameHostElsewhereLocked(ag, now, s); hint != "" {
			st.LastError += ". Причина: " + hint
		} else if fix, hint := a.agentFixLocked(c, h, now, s); fix != nil {
			st.AgentFix = fix
			st.LastError += ". " + hint
		}
		if alt, hint := a.agentAltLocked(c, ag, now, s); alt != nil {
			st.AgentAlt = alt
			st.LastError += ". " + hint
		}
	default:
		if st.lastProbe.IsZero() {
			st.LastError = "ожидание первой проверки от агента " + ag.Hostname + " (обновите агент до версии 1.0.4, если ожидание затянулось)"
		} else {
			st.LastError = "агент " + ag.Hostname + " давно не присылал результат проверки"
		}
	}
	st.Via, st.ViaLabel, st.Checking = "agent", "", false
	if ag != nil {
		st.ViaLabel = "агент " + ag.Hostname
	}
	if st.State != "down" {
		st.State = "unknown"
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func lanKey(d report.LanDevice) string {
	if d.MAC != "" {
		return strings.ToUpper(d.MAC)
	}
	return "ip:" + d.IP
}

// mergeLanLocked adds the devices of a network scan to the inventory.
// The first scan builds the baseline; later new devices are reported.
func (a *App) mergeLanLocked(c *Client, rec *AgentRec, r *report.Report, now time.Time) {
	ls := a.lan[c.ID]
	if ls == nil {
		ls = &LanState{}
		a.lan[c.ID] = ls
	}
	byKey := map[string]*LanDevice{}
	for _, d := range ls.Devices {
		byKey[d.Key] = d
	}
	monitored := map[string]bool{}
	for _, h := range c.Hosts {
		monitored[strings.TrimSpace(h.Address)] = true
	}
	baseline := ls.Scans == 0
	var fresh []*LanDevice
	// контроль сети (netguard.go): адрес, ответивший с другим MAC, — по
	// устройствам, виденным за последние сутки
	ipMAC := map[string]*LanDevice{}
	for _, d := range ls.Devices {
		if d.MAC != "" && d.IP != "" && now.Sub(d.LastSeen) < 24*time.Hour {
			ipMAC[d.IP] = d
		}
	}
	var moved []ngMoved
	for _, d := range r.LanDevices {
		k := lanKey(d)
		if o := ipMAC[d.IP]; o != nil && d.MAC != "" && !baseline && !strings.EqualFold(o.MAC, d.MAC) && !isRandomMAC(d.MAC) && !isRandomMAC(o.MAC) {
			moved = append(moved, ngMoved{IP: d.IP, MAC: strings.ToUpper(d.MAC), Old: o.MAC, Vendor: d.Vendor})
		}
		x := byKey[k]
		if x == nil && d.MAC != "" {
			// the same device seen before without MAC
			if y := byKey["ip:"+d.IP]; y != nil {
				x = y
				x.Key = k
				byKey[k] = x
				delete(byKey, "ip:"+d.IP)
			}
		}
		if x == nil {
			x = &LanDevice{Key: k, FirstSeen: now}
			byKey[k] = x
			ls.Devices = append(ls.Devices, x)
			if !baseline && !monitored[d.IP] {
				x.New = true
				fresh = append(fresh, x)
			}
		}
		x.IP, x.Ms, x.LastSeen, x.Agent, x.Zabbix = d.IP, d.Ms, now, rec.Hostname, d.Zabbix
		if d.SMB || agentKnowsSMB(rec) {
			x.SMB = d.SMB // older agents do not check port 445: keep what a newer one found
		}
		if d.SSH || agentKnowsSSH(rec) {
			// 1.0.198: сканер проверяет порт 22 (SSH-установка агента на
			// Linux), но сервер флаг терял — бейджа «SSH» не было ни у одного
			// устройства, и «⬇ Агент» всегда предлагал установку через WMI
			x.SSH = d.SSH // older agents do not check port 22: keep what a newer one found
		}
		x.Orphan = nil
		if !containsStr(x.SeenBy, rec.ID) {
			x.SeenBy = append(x.SeenBy, rec.ID)
		}
		if d.HW != "" || !agentKnowsHW(rec) {
			x.HW, x.HWProduct = d.HW, d.HWProduct // an older agent does not look: keep what was found
		} else {
			x.HW, x.HWProduct = "", ""
		}
		if d.SNMP != "" {
			x.SNMP, x.SNMPProduct = d.SNMP, d.SNMPProduct
		} else if agentKnowsHW(rec) {
			x.SNMP, x.SNMPProduct = "", "" // a 1.0.20+ agent looked and found nothing
		}
		if d.MAC != "" {
			x.MAC = d.MAC
		}
		if d.Name != "" {
			x.Name = d.Name
		}
		if d.Vendor != "" {
			x.Vendor = d.Vendor
		}
	}
	// keep the list tidy: forget devices not seen for 90 days
	keep := ls.Devices[:0]
	for _, d := range ls.Devices {
		if byKey[d.Key] == d && now.Sub(d.LastSeen) < 90*24*time.Hour {
			keep = append(keep, d)
		}
	}
	ls.Devices = keep
	ls.Scans++
	ls.LastScan, ls.Nets = now, r.LanNets
	if ls.AgentNets == nil {
		ls.AgentNets = map[string][]string{}
	}
	ls.AgentNets[rec.ID] = append([]string{}, r.LanNets...)
	a.pruneLanOrphansLocked(c.ID, now)
	sortLan(ls.Devices)
	for _, d := range fresh {
		title := fmt.Sprintf("%s: новое устройство в сети — %s", c.Name, devTitle(d))
		detail := "Найдено агентом " + rec.Hostname + ". MAC: " + orDash(d.MAC) + ", производитель: " + orDash(d.Vendor) +
			". Если устройство знакомо — отметьте его «Известное» на вкладке «Устройства» клиента или добавьте в мониторинг."
		if isRandomMAC(d.MAC) {
			detail += " Адрес MAC случайный (так делают телефоны и ноутбуки в Wi-Fi) — для всех клиентов тревога по таким устройствам не поднимается."
		}
		a.logLocked("warning", c.ID, title, detail)
		if c.LanAlerts || (a.data.Settings.SecLanAll && !c.SecOff && !isRandomMAC(d.MAC)) {
			a.raiseLocked(alertSpec{Key: "lan:" + c.ID + ":" + d.Key, ClientID: c.ID, Severity: "warning", Title: title, Message: detail})
		}
	}
	a.netGuardLanLocked(c, rec, fresh, moved, now) // контроль локальной сети (netguard.go)
	// Автоустановка агента (1.0.117): пока включена, каждое устройство,
	// всё ещё отмеченное как новое, немедленно получает агента — с
	// проверками и паузами между попытками (autoinstall.go). Работает и
	// для устройств, найденных до включения: пока они «новые».
	if a.data.Settings.AutoInstallOn {
		for _, d := range ls.Devices {
			if d.New && !monitored[d.IP] {
				a.autoInstallLocked(c, d, monitored)
			}
		}
	}
}

func devTitle(d *LanDevice) string {
	s := d.IP
	if d.Name != "" {
		s += " (" + d.Name + ")"
	}
	if d.Vendor != "" {
		s += ", " + d.Vendor
	}
	return s
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func sortLan(list []*LanDevice) {
	ipNum := func(s string) uint32 {
		ip := net.ParseIP(s).To4()
		if ip == nil {
			return 0
		}
		return uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
	}
	sort.Slice(list, func(i, j int) bool { return ipNum(list[i].IP) < ipNum(list[j].IP) })
}

// guessKind suggests a host type from the manufacturer.
func guessKind(vendor string) string {
	v := strings.ToLower(vendor)
	switch {
	case strings.Contains(v, "hikvision") || strings.Contains(v, "dahua"):
		return "camera"
	case strings.Contains(v, "synology"):
		return "nas"
	case strings.Contains(v, "mikrotik") || strings.Contains(v, "keenetic") || strings.Contains(v, "zyxel") ||
		strings.Contains(v, "tp-link") || strings.Contains(v, "ubiquiti"):
		return "router"
	case strings.Contains(v, "виртуальная") || strings.Contains(v, "supermicro"):
		return "server"
	}
	return "other"
}

// ---------------------------------------------------------------- API

// lanView is the device inventory with the monitoring state of each device.
type lanAgentInfo struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Version  string    `json:"version"`
	Online   bool      `json:"online"`
	LastSeen time.Time `json:"lastSeen"`
	Global   bool      `json:"global"` // installed with the common key
	Remote   string    `json:"remote,omitempty"`
}

type lanView struct {
	LanState
	ScanOn bool     `json:"scanOn"`
	Alerts bool     `json:"alerts"`
	Agents []string `json:"agents"`
	// AgentInfo: version and link state of the agents (why there is no scan yet)
	AgentInfo []lanAgentInfo `json:"agentInfo"`
	Monitored []string       `json:"monitored"` // addresses of the client's hosts
	ZabbixOn  []string       `json:"zabbixOn"`  // addresses of the hosts polled over Zabbix
	HWOn      []string       `json:"hwOn"`      // addresses of the hosts with the RAID monitoring
	// No agent: why, and an agent to attach (agentfix.go)
	AgentHint string    `json:"agentHint,omitempty"`
	AgentFix  *AgentFix `json:"agentFix,omitempty"`
	// Remote installation of the agent (install.go): the main agent that does
	// it or why it is not possible, the addresses that already have an agent
	// and the progress of the installations.
	InstallVia string         `json:"installVia,omitempty"`
	// InstallAgentID: главный агент, который ставит агентов и сканирует сеть,
	// — адресат команды «📡 Сканировать сеть» (lan-scan)
	InstallAgentID string         `json:"installAgentId,omitempty"`
	InstallWhy string         `json:"installWhy,omitempty"`
	AgentIPs   []string       `json:"agentIps"`
	Installs   []*installView `json:"installs"`
	// AutoInstall: автоустановка агентов включена — подсветка кнопки
	// «⚙ Автоустановка агентов» в панели этой страницы (autoinstall.go)
	AutoInstall bool `json:"autoInstall"`
}

func (a *App) apiLan(w http.ResponseWriter, r *http.Request, seg []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	c := a.findClient(seg[1])
	if c == nil {
		writeErr(w, 404, "клиент не найден")
		return
	}
	a.pruneLanOrphansLocked(c.ID, time.Now())
	ls := a.lan[c.ID]
	if ls == nil {
		ls = &LanState{Devices: []*LanDevice{}}
	}
	find := func(key string) *LanDevice {
		for _, d := range ls.Devices {
			if d.Key == key {
				return d
			}
		}
		return nil
	}
	if len(seg) == 2 && r.Method == "GET" {
		v := lanView{LanState: *ls, ScanOn: !c.LanScanOff, Alerts: c.LanAlerts, Agents: []string{}, Monitored: []string{}, ZabbixOn: []string{}, HWOn: []string{}, AgentIPs: []string{}}
		if m, why := a.installMainLocked(c, ""); m != nil {
			v.InstallVia = m.Hostname
			v.InstallAgentID = m.ID // «📡 Сканировать сеть» шлёт команду lan-scan этому агенту
		} else {
			v.InstallWhy = why
		}
		if !a.data.Settings.AgentTLS {
			v.InstallVia, v.InstallWhy = "", "включите «Шифрование TLS» для агентов (Настройки → «Агенты на серверах клиентов»): пароль передаётся только по защищённому каналу"
		}
		v.AutoInstall = a.data.Settings.AutoInstallOn
		v.Installs = a.installViewsLocked(c)
		if v.Devices == nil {
			v.Devices = []*LanDevice{}
		}
		for _, ag := range a.clientAgentsLocked(c.ID) {
			v.Agents = append(v.Agents, ag.Hostname)
			info := lanAgentInfo{ID: ag.ID, Name: ag.Hostname, LastSeen: ag.LastSeen, Global: ag.ViaGlobalKey, Remote: ag.RemoteAddr,
				Online: time.Since(ag.LastSeen) < agentStale(a.data.Settings)}
			if ag.Report != nil {
				info.Version = ag.Report.AgentVersion
			}
			v.AgentInfo = append(v.AgentInfo, info)
			if time.Since(ag.LastSeen) < agentStale(a.data.Settings) && ag.Source == "" {
				v.AgentIPs = append(v.AgentIPs, ag.RemoteAddr)
				if ag.Report != nil {
					v.AgentIPs = append(v.AgentIPs, ag.Report.IPs...)
				}
			}
		}
		if len(v.Agents) == 0 {
			now := time.Now()
			for _, h := range c.Hosts {
				if h.Kind != "router" {
					if fix, hint := a.agentFixLocked(c, h, now, a.data.Settings); fix != nil {
						v.AgentFix, v.AgentHint = fix, hint
						break
					}
				}
			}
			if v.AgentHint == "" {
				_, v.AgentHint = a.agentFixLocked(c, &Host{}, now, a.data.Settings)
			}
		}
		for _, h := range c.Hosts {
			if ad := strings.TrimSpace(h.Address); ad != "" {
				v.Monitored = append(v.Monitored, ad)
				if h.Zabbix {
					v.ZabbixOn = append(v.ZabbixOn, ad)
				}
				if h.HW {
					v.HWOn = append(v.HWOn, ad)
					if h.HWAddr != "" {
						v.HWOn = append(v.HWOn, strings.TrimSpace(h.HWAddr))
					}
				}
			}
		}
		writeJSON(w, v)
		return
	}
	var req struct {
		Key    string   `json:"key"`
		Keys   []string `json:"keys"` // install-batch
		// Method of install-batch: "" — авто (по данным сканирования: SSH без
		// SMB → Linux по SSH, остальное — Windows), "win" — Windows (SMB/WMI),
		// "linux" — Linux (SSH). Выбор в модалке установки (1.0.229).
		Method string   `json:"method"`
		// Light: лёгкая версия агента (только мониторинг) — Windows (1.0.295)
		Light  bool     `json:"light"`
		Name   string   `json:"name"`
		Kind   string   `json:"kind"`
		Note   string   `json:"note"`
		Zabbix bool     `json:"zabbix"`
		// "hw": the login of the ESXi / iDRAC found (read-only user)
		Login    string `json:"login"`
		Password string `json:"password"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if len(seg) == 3 && seg[2] == "install-batch" && r.Method == "POST" {
		// «Установить агента на выбранные»: one login for all, sent to every
		// main agent once with the list of its computers (install.go). Выбор
		// Windows/Linux: linux — все по SSH; win — все как Windows; авто —
		// по данным сканирования (SSH без SMB → Linux).
		var devs []*LanDevice
		var missing []installSkip
		for _, k := range req.Keys {
			if d := find(k); d != nil {
				devs = append(devs, d)
			} else {
				missing = append(missing, installSkip{IP: k, Why: "устройство больше не в списке"})
			}
		}
		res, err := func() (*installBatchResult, error) {
			switch {
			case req.Method == "linux":
				return a.startInstallBatchLinuxLocked(c, devs, req.Login, req.Password)
			case req.Method == "win":
				return a.startInstallBatchLocked(c, devs, req.Login, req.Password, req.Light)
			default:
				// Проверки уровня запроса — один раз и как раньше (иначе
				// ошибка части уйдёт в Skipped и будет 200 вместо 400):
				// логин, пустой список, лимит за один раз.
				if err := a.installLoginErr(strings.TrimSpace(req.Login), req.Password); err != nil {
					return nil, err
				}
				if len(devs) == 0 {
					return nil, fmt.Errorf("не выбрано ни одного компьютера")
				}
				if len(devs) > installBatchMax {
					return nil, fmt.Errorf("за один раз можно установить агента не больше чем на %d компьютеров", installBatchMax)
				}
				var lin, win []*LanDevice
				for _, d := range devs {
					if d.SSH && !d.SMB {
						lin = append(lin, d)
					} else {
						win = append(win, d)
					}
				}
				out := &installBatchResult{Started: []*installView{}, Skipped: []installSkip{}, Mains: []string{}}
				// ошибка одной части (например, главный агент старой версии
				// без SSH-установки) не отменяет другую часть — устройства
				// уходят в Skipped с причиной
				if len(lin) > 0 {
					if l, err := a.startInstallBatchLinuxLocked(c, lin, req.Login, req.Password); err != nil {
						for _, d := range lin {
							out.Skipped = append(out.Skipped, installSkip{IP: d.IP, Name: d.Name, Why: err.Error()})
						}
					} else {
						out.Started = append(out.Started, l.Started...)
						out.Skipped = append(out.Skipped, l.Skipped...)
						out.Mains = append(out.Mains, l.Mains...)
					}
				}
				if len(win) > 0 {
					if wr, err := a.startInstallBatchLocked(c, win, req.Login, req.Password, req.Light); err != nil {
						for _, d := range win {
							out.Skipped = append(out.Skipped, installSkip{IP: d.IP, Name: d.Name, Why: err.Error()})
						}
					} else {
						out.Started = append(out.Started, wr.Started...)
						out.Skipped = append(out.Skipped, wr.Skipped...)
						out.Mains = append(out.Mains, wr.Mains...)
					}
				}
				return out, nil
			}
		}()
		req.Password = ""
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		res.Skipped = append(res.Skipped, missing...)
		writeJSON(w, res)
		return
	}
	d := find(req.Key)
	if d == nil {
		writeErr(w, 404, "устройство не найдено")
		return
	}
	switch {
	case len(seg) == 3 && seg[2] == "known" && r.Method == "POST":
		d.New = false
		if req.Note != "" {
			d.Note = strings.TrimSpace(req.Note)
		}
		a.resolveLocked("lan:"+c.ID+":"+d.Key, "", true)
	case len(seg) == 3 && seg[2] == "forget" && r.Method == "POST":
		for i, x := range ls.Devices {
			if x == d {
				ls.Devices = append(ls.Devices[:i], ls.Devices[i+1:]...)
				break
			}
		}
		a.resolveLocked("lan:"+c.ID+":"+d.Key, "", true)
	case len(seg) == 3 && seg[2] == "wol" && r.Method == "POST":
		// «⏻ Включить (WOL)»: magic-пакет отправляет агент сети, который
		// видел устройство (SeenBy), с разрешёнными командами (1.0.51)
		if d.MAC == "" {
			writeErr(w, 400, "у устройства неизвестен MAC (найдено только по имени/IP) — включить по сети нельзя")
			return
		}
		aid, via := "", ""
		for _, id := range d.SeenBy {
			rec := a.agents[id]
			if rec == nil || rec.ClientID != c.ID || rec.Source != "" || rec.isVirtual() || rec.Report == nil || !rec.Report.CommandsEnabled {
				continue
			}
			if time.Since(rec.LastSeen) >= agentStale(a.data.Settings) {
				continue
			}
			aid, via = id, rec.Hostname
			break
		}
		if aid == "" {
			writeErr(w, 400, "нет агента этого клиента на связи с разрешёнными командами — некому отправить magic-пакет")
			return
		}
		if _, err := a.queueCommandLocked(aid, "wol", d.MAC); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		writeJSON(w, map[string]string{"via": via, "mac": d.MAC})
	case len(seg) == 3 && seg[2] == "install" && r.Method == "POST":
		// «Установить агента»: the login goes to the main agent once (install.go)
		v, err := a.startInstallLocked(c, d, req.Login, req.Password, req.Light)
		req.Password = ""
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		writeJSON(w, v)
		return
	case len(seg) == 3 && seg[2] == "install-linux" && r.Method == "POST":
		// «Установить агента» на Linux-сервер: по SSH, учётная запись
		// (root или sudo) идёт главному агенту один раз (install_ssh.go)
		v, err := a.startInstallLinuxLocked(c, d, req.Login, req.Password)
		req.Password = ""
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		writeJSON(w, v)
		return
	case len(seg) == 3 && seg[2] == "zabbix" && r.Method == "POST":
		// "a Zabbix agent was found — connect it": on the monitored host
		var h *Host
		for _, x := range c.Hosts {
			if strings.TrimSpace(x.Address) == d.IP {
				h = x
				break
			}
		}
		if h == nil {
			writeErr(w, 404, "устройство не в мониторинге — сначала добавьте его")
			return
		}
		h.Zabbix = true
		c.UpdatedAt = time.Now()
		a.logLocked("info", c.ID, "Подключён Zabbix-агент: "+h.Name, "Данные мониторинга будут получаться с Zabbix-агента "+d.IP+":10050")
		a.requestSave()
		a.wake()
		writeJSON(w, h)
		return
	case len(seg) == 3 && seg[2] == "hw" && r.Method == "POST":
		// "ESXi / iDRAC found — monitor the RAID": on the monitored host with
		// this address, or a new host polled by the client's agent
		if d.HW == "" {
			writeErr(w, 400, "на этом устройстве не найден ESXi или iDRAC/iLO")
			return
		}
		login := strings.TrimSpace(req.Login)
		if login == "" {
			writeErr(w, 400, "укажите логин пользователя только для чтения")
			return
		}
		var h *Host
		for _, x := range c.Hosts {
			if strings.TrimSpace(x.Address) == d.IP || strings.TrimSpace(x.HWAddr) == d.IP {
				h = x
				break
			}
		}
		kind := map[string]string{"esxi": "esxi", "redfish": "bmc"}[d.HW]
		if h == nil {
			name := strings.TrimSpace(req.Name)
			if name == "" {
				name = d.Name
			}
			if name == "" {
				name = kindName(kind) + " " + d.IP
			}
			var parent string
			for _, x := range c.Hosts {
				if x.Kind == "router" {
					parent = x.ID
					break
				}
			}
			h = &Host{ID: newID(), Name: name, Kind: kind, Conn: "agent", Address: d.IP, Agent: d.Agent, Ping: true, TCPPorts: "443",
				Enabled: true, Model: d.HWProduct, ParentID: parent, Notes: strings.TrimSpace("MAC: " + d.MAC)}
			c.Hosts = append(c.Hosts, h)
			d.New = false
			a.resolveLocked("lan:"+c.ID+":"+d.Key, "", true)
		} else if h.Address != d.IP && h.HWAddr == "" {
			h.HWAddr = d.IP // e.g. the server itself is monitored, the iDRAC has its own address
		}
		if h.HW && h.Login != "" && h.Login != login && req.Password == "" {
			writeErr(w, 400, "укажите пароль")
			return
		}
		h.HW, h.HWKind, h.Login = true, d.HW, login
		if req.Password != "" {
			h.Password = req.Password
		}
		if h.Password == "" {
			writeErr(w, 400, "укажите пароль")
			return
		}
		if st := a.status[h.ID]; st != nil {
			st.hwNext = time.Time{}
		}
		c.UpdatedAt = time.Now()
		a.logLocked("info", c.ID, "Подключён мониторинг RAID: "+h.Name, d.HWProduct+", "+d.IP+" — опрашивает агент "+d.Agent)
		a.requestSave()
		a.wake()
		writeJSON(w, map[string]interface{}{"host": h.Name, "tls": a.data.Settings.AgentTLS})
		select {
		case a.agentSave <- struct{}{}:
		default:
		}
		return
	case len(seg) == 3 && seg[2] == "add" && r.Method == "POST":
		name := strings.TrimSpace(req.Name)
		if name == "" {
			name = d.Name
		}
		kind := req.Kind
		if kind == "" && d.SNMP != "" {
			kind = d.SNMP // a UPS / printer answered SNMP during the scan
		}
		if kind == "" {
			kind = guessKind(d.Vendor)
		}
		if name == "" {
			name = kindName(kind) + " " + d.IP
		}
		var parent string
		for _, h := range c.Hosts {
			if h.Kind == "router" {
				parent = h.ID
				break
			}
		}
		h := &Host{ID: newID(), Name: name, Kind: kind, Conn: "agent", Address: d.IP, Agent: d.Agent, Ping: true,
			Enabled: true, Model: d.Vendor, ParentID: parent, Notes: strings.TrimSpace("MAC: " + d.MAC)}
		if req.Zabbix {
			h.Zabbix = true // the client's agent polls the Zabbix agent (lan.go probesForLocked)
		}
		if (kind == "ups" || kind == "printer") && d.SNMP == kind {
			h.SNMP, h.Model = true, d.SNMPProduct // the agent polls it over SNMP (devProbe)
		}
		c.Hosts = append(c.Hosts, h)
		c.UpdatedAt = time.Now()
		d.New = false
		a.resolveLocked("lan:"+c.ID+":"+d.Key, "", true)
		a.requestSave()
		a.wake()
		writeJSON(w, h)
		select {
		case a.agentSave <- struct{}{}:
		default:
		}
		return
	default:
		writeErr(w, 404, "неизвестное действие")
		return
	}
	select {
	case a.agentSave <- struct{}{}:
	default:
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// lanOrphanTTL: a device found before 1.0.25 by an agent that left the client
// stays this long — the remaining agents of the client scan every hour and
// keep the devices they see.
const lanOrphanTTL = 3 * time.Hour

// agentLeftClientLocked removes from the device list of client clientID what
// agent rec found there: an agent was moved to another client or unassigned
// (two servers with the same name at different clients: a server of one
// client was attached to the other and its network appeared there).
func (a *App) agentLeftClientLocked(rec *AgentRec, clientID string, now time.Time) {
	ls := a.lan[clientID]
	if ls == nil || clientID == "" {
		return
	}
	keep := ls.Devices[:0]
	removed := 0
	for _, d := range ls.Devices {
		switch {
		case containsStr(d.SeenBy, rec.ID):
			var rest []string
			for _, id := range d.SeenBy {
				if id != rec.ID {
					rest = append(rest, id)
				}
			}
			d.SeenBy = rest
			if len(rest) == 0 {
				a.resolveLocked("lan:"+clientID+":"+d.Key, "", true)
				removed++
				continue
			}
		case len(d.SeenBy) == 0 && d.Orphan == nil && strings.EqualFold(d.Agent, rec.Hostname):
			t := now
			d.Orphan = &t
		}
		keep = append(keep, d)
	}
	ls.Devices = keep
	if removed > 0 {
		cname := clientID
		if c := a.findClient(clientID); c != nil {
			cname = c.Name
		}
		a.logLocked("info", clientID, fmt.Sprintf("Агент %s больше не относится к клиенту «%s»: убрано найденных им устройств — %d", rec.Hostname, cname, removed),
			"Устройства, которые находил только этот агент, удалены из списка «Устройства» клиента.")
	}
}

// pruneLanOrphansLocked drops the devices that do not belong to the client's
// network any more:
//   - of an agent that left the client (found before 1.0.25) that no other
//     agent of the client has seen since;
//   - outside the networks all the client's agents scan and not seen for
//     lanOrphanTTL — left from the time a server of another client (a
//     namesake) reported for this client.
func (a *App) pruneLanOrphansLocked(clientID string, now time.Time) {
	ls := a.lan[clientID]
	if ls == nil {
		return
	}
	var nets []*net.IPNet
	known := len(ls.AgentNets) > 0
	cur := map[string]bool{}
	for _, ag := range a.clientAgentsLocked(clientID) {
		cur[ag.ID] = true
		list, ok := ls.AgentNets[ag.ID]
		if !ok {
			known = false // not scanned since 1.0.25: the networks are unknown
		}
		for _, s := range list {
			if _, n, err := net.ParseCIDR(s); err == nil {
				nets = append(nets, n)
			}
		}
	}
	for id := range ls.AgentNets {
		if !cur[id] {
			delete(ls.AgentNets, id) // the agent left the client
		}
	}
	inNets := func(ip string) bool {
		p := net.ParseIP(ip)
		for _, n := range nets {
			if p != nil && n.Contains(p) {
				return true
			}
		}
		return false
	}
	keep := ls.Devices[:0]
	removed := 0
	for _, d := range ls.Devices {
		orphan := d.Orphan != nil && now.Sub(*d.Orphan) >= lanOrphanTTL
		foreign := known && len(nets) > 0 && now.Sub(d.LastSeen) >= lanOrphanTTL && !inNets(d.IP)
		if orphan || foreign {
			a.resolveLocked("lan:"+clientID+":"+d.Key, "", true)
			removed++
			continue
		}
		keep = append(keep, d)
	}
	ls.Devices = keep
	if removed > 0 {
		a.logLocked("info", clientID, fmt.Sprintf("Из списка устройств убрано %d устройств вне сетей агентов клиента", removed),
			"Их давно не находили, и они не входят в сети, которые сканируют агенты клиента. Обычно это остатки сети одноимённого сервера другого клиента.")
	}
}


func (a *App) applyAgentNetworkSNMPLocked(c *Client, h *Host, n *report.NetworkSNMP, errText, agent string, s Settings, now time.Time) {
	st := a.status[h.ID]
	if st == nil { return }
	prev := st.SNMP
	out := &SNMPStatus{At:now, Profile:h.Kind}
	if n != nil {
		out.SysName, out.SysDescr, out.UptimeSec = n.SysName, n.SysDescr, n.UptimeSec
		out.CPUPercent, out.MemTotalBytes, out.MemUsedBytes, out.TemperatureC = n.CPUPercent, n.MemTotalBytes, n.MemUsedBytes, n.TemperatureC
		for _, x := range n.Storage { out.Storage = append(out.Storage, SNMPStorage{Description:x.Description,Kind:x.Kind,SizeBytes:x.SizeBytes,UsedBytes:x.UsedBytes,UsedPct:x.UsedPct}) }
		for _, x := range n.Ifs { out.Ifs = append(out.Ifs, SNMPIf{Index:x.Index,Name:x.Name,Alias:x.Alias,Up:x.Up,InBps:x.InBps,OutBps:x.OutBps,InErrors:x.InErrors,OutErrors:x.OutErrors,in:x.InOctets,out:x.OutOctets,is64:x.Counter64}) }
	} else if prev != nil {
		out.SysName, out.SysDescr, out.UptimeSec = prev.SysName, prev.SysDescr, prev.UptimeSec
		out.Ifs, out.Storage = prev.Ifs, prev.Storage
		out.CPUPercent, out.MemTotalBytes, out.MemUsedBytes, out.TemperatureC = prev.CPUPercent, prev.MemTotalBytes, prev.MemUsedBytes, prev.TemperatureC
	}
	if errText != "" { out.Error = trimRunes(errText, 240) }
	st.SNMP = out
	if n == nil { return }
	if prev != nil && prev.Error == "" && prev.UptimeSec > 0 && n.UptimeSec < prev.UptimeSec &&
		n.UptimeSec+60 < prev.UptimeSec+int64(now.Sub(prev.At).Seconds()) {
		a.raiseLocked(alertSpec{Key:"snmp:"+h.ID+":reboot:"+strconv.FormatInt(now.Unix(),10),ClientID:c.ID,HostID:h.ID,Severity:"warning",
			Title:c.Name+": "+h.Name+" перезагрузился",
			Message:fmt.Sprintf("Время работы SNMP-устройства сброшено с %s до %s. Опрос через агента %s.",humanDuration(time.Duration(prev.UptimeSec)*time.Second),humanDuration(time.Duration(n.UptimeSec)*time.Second),agent),
			OneShot:true})
	}
	if n.CPUPercent > 0 { a.history.Add("snmp:"+h.ID+":cpu",now,float64(n.CPUPercent)) }
	if n.MemTotalBytes > 0 { a.history.Add("snmp:"+h.ID+":memory",now,float64(n.MemUsedBytes)*100/float64(n.MemTotalBytes)) }
	if n.TemperatureC != 0 { a.history.Add("snmp:"+h.ID+":temperature",now,n.TemperatureC) }
	keep := map[string]bool{}
	raise := func(suffix, title, msg string) {
		key := "snmp:"+h.ID+":"+suffix
		keep[key] = true
		a.raiseLocked(alertSpec{Key:key,ClientID:c.ID,HostID:h.ID,Severity:"warning",Title:c.Name+": "+h.Name+" — "+title,Message:msg+" (опрос через агента "+agent+")"})
	}
	cpuLimit:=s.CPUWarnPct; if cpuLimit<=0 { cpuLimit=85 }
	if n.CPUPercent>0 && float64(n.CPUPercent)>=cpuLimit { raise("cpu",fmt.Sprintf("CPU %d%%",n.CPUPercent),"Высокая загрузка процессора по SNMP.") }
	memLimit:=s.MemWarnPct; if memLimit<=0 { memLimit=90 }
	if n.MemTotalBytes>0 && float64(n.MemUsedBytes)*100/float64(n.MemTotalBytes)>=memLimit {
		pct:=int(float64(n.MemUsedBytes)*100/float64(n.MemTotalBytes)+0.5)
		raise("memory",fmt.Sprintf("память %d%%",pct),"Высокая утилизация памяти по SNMP.")
	}
	if n.TemperatureC>=75 { raise("temperature",fmt.Sprintf("температура %.1f °C",n.TemperatureC),"Температура превышает общий порог 75 °C; уточните порог производителя.") }
	for _, x := range n.Storage {
		// disks only, keyed by the partition name (see applySNMPLocked)
		kind := x.Kind
		if kind == "" {
			kind = devmon.StorageKind("", x.Description)
		}
		if kind == devmon.StorageDisk && x.UsedPct >= 90 {
			raise("storage:"+devmon.StorageAlertKey(x.Description), fmt.Sprintf("%s заполнено на %.0f%%", x.Description, x.UsedPct), "Заканчивается свободное место на хранилище.")
		}
	}
	watch:=watchedIfs(h.SNMPIfs)
	for _,x:=range n.Ifs {
		if ifMatches(watch,&SNMPIf{Index:x.Index,Name:x.Name,Alias:x.Alias}) && !x.Up {
			raise("if:"+strings.ToLower(x.Name),"интерфейс "+x.Name+" не работает","Контролируемый сетевой интерфейс имеет состояние link down.")
		}
		if x.Up && x.InBps+x.OutBps>0 {
			a.history.Add("snmp:"+h.ID+":"+x.Name+":in",now,x.InBps/1e6)
			a.history.Add("snmp:"+h.ID+":"+x.Name+":out",now,x.OutBps/1e6)
		}
	}
	for _,al:=range a.alerts {
		if !al.Active || !strings.HasPrefix(al.Key,"snmp:"+h.ID+":") || strings.HasPrefix(al.Key,"snmp:"+h.ID+":reboot:") { continue }
		if !keep[al.Key] { a.resolveLocked(al.Key,c.Name+": показатели SNMP вернулись в норму",false) }
	}
}
