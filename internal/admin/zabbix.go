package admin

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/zabbix"
)

// Servers of clients that already have a configured Zabbix agent are
// monitored without Zentrix CSL Agent: the Zabbix agent is polled in passive
// mode (package zabbix) and its data is turned into an ordinary agent report.
// Such a "virtual agent" (AgentRec.Source == "zabbix") is shown on the
// Agents page and goes through the same analysis as Zentrix CSL Agent: disks,
// CPU, memory, disk forecast, stopped services, 1C / SQL services, rphost
// memory. What Zabbix can't give in passive mode (event log, S.M.A.R.T.,
// backups, remote commands) stays a feature of Zentrix CSL Agent.
//
// Who polls: this computer for direct / VPN hosts; the client's Zentrix CSL
// Agent for hosts of the local network (conn "agent", report.Probe.Zabbix).

// ZabbixInfo is the polling state shown with the host.
type ZabbixInfo struct {
	OK      bool      `json:"ok"`
	Error   string    `json:"error,omitempty"`
	At      time.Time `json:"at"`
	AgentID string    `json:"agentId,omitempty"` // virtual agent with the data
	Version string    `json:"version,omitempty"`
	Via     string    `json:"via,omitempty"` // agent that polls; empty = this computer
}

func (r *AgentRec) isZabbix() bool { return r.Source == "zabbix" }

// zabbixRecID is the ID of the virtual agent of a host.
func zabbixRecID(clientID, hostID string) string {
	sum := sha1.Sum([]byte("zbx|" + clientID + "|" + hostID))
	return hex.EncodeToString(sum[:8])
}

// zabbixAddr returns host:port of the Zabbix agent of a host.
func zabbixAddr(h *Host) string {
	host := strings.TrimSpace(h.ZabbixAddr)
	if host == "" {
		host = strings.TrimSpace(h.Address)
		if (h.Conn == "vpn" || host == "") && h.VPNIP != "" {
			host = h.VPNIP
		}
	}
	return zabbix.Addr(host, h.ZabbixPort)
}

// zabbixEvery is the polling period: the host interval, at least a minute.
func zabbixEvery(h *Host, s Settings) int {
	every := h.Interval
	if every <= 0 {
		every = s.DefaultInterval
	}
	if every < 60 {
		every = 60
	}
	return every
}

func (a *App) runZabbix(c *Client, h Host, s Settings) {
	a.sem <- struct{}{}
	defer func() { <-a.sem }()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	r, err := zabbix.Collect(ctx, zabbixAddr(&h), zabbix.Options{Timeout: zabbixTimeout(&h, s), Watch: watchedServices(c)})
	cancel()
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	st := a.status[h.ID]
	if st == nil {
		return
	}
	st.zbxBusy = false
	st.zbxNext = now.Add(time.Duration(zabbixEvery(&h, s)) * time.Second)
	cl := a.findClient(c.ID)
	if cl == nil {
		return
	}
	hp := a.findHostIn(cl, h.ID)
	if hp == nil || !hp.Zabbix {
		return
	}
	msg := ""
	if err != nil {
		msg = err.Error()
		st.zbxNext = now.Add(30 * time.Second) // retry sooner
	}
	a.applyZabbixLocked(cl, hp, r, msg, "", now)
}

func zabbixTimeout(h *Host, s Settings) time.Duration {
	t := h.Timeout
	if t <= 0 {
		t = s.DefaultTimeout
	}
	if t < 3000 {
		t = 3000 // Zabbix agents answer within their own Timeout (3 s by default)
	}
	return time.Duration(t) * time.Millisecond
}

func (a *App) findHostIn(c *Client, id string) *Host {
	for _, h := range c.Hosts {
		if h.ID == id {
			return h
		}
	}
	return nil
}

// applyZabbixLocked stores the result of a Zabbix poll (by this computer or
// by an agent named via) and analyses it like an agent report.
func (a *App) applyZabbixLocked(c *Client, h *Host, r *report.Report, errMsg, via string, now time.Time) {
	st := a.status[h.ID]
	if st == nil {
		return
	}
	id := zabbixRecID(c.ID, h.ID)
	rec := a.agents[id]
	info := &ZabbixInfo{OK: r != nil && errMsg == "", Error: errMsg, At: now, Via: via}
	if rec != nil {
		info.AgentID = id
	}
	if r == nil || errMsg != "" {
		if info.Error == "" {
			info.Error = "нет ответа"
		}
		if prev := st.Zabbix; prev != nil {
			info.Version = prev.Version
		}
		st.Zabbix = info
		if rec != nil {
			rec.PollErr = info.Error
		}
		return
	}
	if rec != nil && rec.Report != nil && !r.CollectedAt.IsZero() && !r.CollectedAt.After(rec.Report.CollectedAt) {
		st.Zabbix = &ZabbixInfo{OK: true, At: rec.LastSeen, AgentID: id, Version: rec.Report.AgentVersion, Via: via}
		return // the agent repeats a result already applied
	}
	if rec == nil {
		rec = &AgentRec{ID: id, FirstSeen: now, LastEventTime: now}
		a.agents[id] = rec
		a.logLocked("info", c.ID, "Подключён Zabbix-агент: "+h.Name, fmt.Sprintf("Клиент: %s, адрес %s, %s", c.Name, zabbixAddr(h), r.AgentVersion))
	}
	// reboot: the uptime went back
	if old := rec.Report; old != nil && old.UptimeSec > 0 && r.UptimeSec > 0 && r.UptimeSec+120 < old.UptimeSec {
		a.raiseLocked(alertSpec{Key: "agent:" + id + ":reboot:" + strconv.FormatInt(now.Unix(), 10), ClientID: c.ID, AgentID: id, Severity: "warning",
			Title:   fmt.Sprintf("%s / %s: сервер перезагрузился", c.Name, h.Name),
			Message: fmt.Sprintf("По данным Zabbix-агента время работы сброшено: %s (было %s).", humanDuration(time.Duration(r.UptimeSec)*time.Second), humanDuration(time.Duration(old.UptimeSec)*time.Second)),
			OneShot: true})
	}
	rec.Source, rec.HostID, rec.ClientID, rec.Via, rec.PollErr = "zabbix", h.ID, c.ID, via, ""
	rec.Hostname = h.Name
	if r.Hostname != "" && !strings.EqualFold(r.Hostname, h.Name) {
		rec.Hostname = h.Name + " (" + r.Hostname + ")"
	}
	rec.RemoteAddr = zabbixAddr(h)
	rec.LastSeen = now
	rec.Report = r
	rec.CPUHistory = appendCap(rec.CPUHistory, r.CPU, 120)
	rec.MemHistory = appendCap(rec.MemHistory, r.MemPct, 120)
	a.recordAgentHistoryLocked(rec, now)
	a.resolveLocked("agent:"+id+":offline", fmt.Sprintf("Zabbix-агент %s / %s снова отвечает", c.Name, h.Name), false)
	a.analyzeLocked(rec, a.data.Settings)
	info.AgentID, info.Version = id, r.AgentVersion
	st.Zabbix = info
	select {
	case a.agentSave <- struct{}{}:
	default:
	}
}

// checkZabbixOfflineLocked raises "Zabbix agent does not answer" when there
// is no data for longer than the agent offline limit. When the whole host is
// down its own alert covers the problem.
func (a *App) checkZabbixOfflineLocked(rec *AgentRec, limit time.Duration) {
	if time.Since(rec.LastSeen) <= limit {
		return
	}
	if st := a.status[rec.HostID]; st != nil && (st.State == "down" || st.State == "paused" || st.State == "disabled") {
		return
	}
	why := rec.PollErr
	if why == "" {
		why = "нет данных"
	}
	who := "этого компьютера"
	if rec.Via != "" {
		who = "агента " + rec.Via
	}
	a.raiseLocked(alertSpec{Key: "agent:" + rec.ID + ":offline", ClientID: rec.ClientID, AgentID: rec.ID, Severity: "warning",
		Title: a.agentTitle(rec) + ": Zabbix-агент не отвечает",
		Message: fmt.Sprintf("Последние данные: %s (%s назад). Опрос с %s: %s. Узел при этом доступен — проверьте службу Zabbix Agent на сервере.",
			rec.LastSeen.Local().Format("02.01.2006 15:04"), humanDuration(time.Since(rec.LastSeen)), who, trimRunes(why, 300))})
}

// dropZabbixRecsLocked removes virtual agents of hosts that were deleted or
// whose Zabbix polling was switched off.
func (a *App) dropZabbixRecsLocked() {
	for id, rec := range a.agents {
		if !rec.isZabbix() {
			continue
		}
		keep := false
		if c := a.findClient(rec.ClientID); c != nil {
			if h := a.findHostIn(c, rec.HostID); h != nil && h.Zabbix {
				keep = true
			}
		}
		if !keep {
			delete(a.agents, id)
			for _, al := range a.alerts {
				if al.Active && strings.HasPrefix(al.Key, "agent:"+id+":") {
					a.resolveLocked(al.Key, "", true)
				}
			}
			a.history.Delete("agent:" + id + ":")
		}
	}
	for _, c := range a.data.Clients {
		for _, h := range c.Hosts {
			if st := a.status[h.ID]; st != nil && st.Zabbix != nil && !h.Zabbix {
				st.Zabbix = nil
			}
		}
	}
}

// apiZabbixTest checks the Zabbix agent of a host from the editor.
func (a *App) apiZabbixTest(w http.ResponseWriter, r *http.Request) {
	var h Host
	if err := readJSON(r, &h); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cleanHost(&h)
	h.Zabbix = true
	if h.Conn == "agent" {
		writeErr(w, 400, "этот узел в локальной сети клиента: Zabbix-агент опрашивает агент Zentrix CSL клиента (версии 1.0.8 и новее). Сохраните карточку — данные появятся в течение пары минут, ошибки — в описании узла")
		return
	}
	addr := zabbixAddr(&h)
	if strings.HasPrefix(addr, ":") {
		writeErr(w, 400, "укажите адрес узла")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	in, err := zabbix.Ping(ctx, addr, zabbixTimeout(&h, a.Settings()))
	if err != nil {
		writeErr(w, 400, addr+": "+err.Error())
		return
	}
	writeJSON(w, map[string]interface{}{"address": addr, "info": in})
}
