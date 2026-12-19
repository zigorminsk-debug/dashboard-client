package admin

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/version"
)

// Standby server (failover), the part that runs on the main server.
//
// Administrator workstations with the "full" role keep an encrypted copy of
// the server data (replica, GET /api/failover/replica every few minutes)
// and say hello every minute (POST /api/failover/hello) with their addresses
// and the reachability of the clients' hosts from them. Agents of clients
// check which workstations they can reach (report.CandResult). From this the
// server ranks the candidates ("the best channel": the share of agents that
// reach the workstation, then the share of hosts the workstation reaches,
// then the latency) and gives the plan to the workstations and the ordered
// list of standby URLs to the agents.
//
// When the main server stops answering, the workstations elect the standby
// by this plan (standby.go): it starts monitoring with the replica and the
// same TLS certificate (agents keep their pinned fingerprint), the agents and
// the other workstations switch to it. When the main server is back, the
// standby sends what happened meanwhile (POST /api/failover/return: incidents,
// journal, fresh agent reports) and stops.

const (
	foHelloEvery   = time.Minute
	foReplicaEvery = 5 * time.Minute
	foPeerStale    = 10 * time.Minute // hello older than this: not a candidate
	foReplicaStale = 30 * time.Minute
	foMaxPeers     = 6
	foMaxTargets   = 40
	foDefaultAfter = 60               // seconds without the server before a takeover
	foRankDelay    = 30 * time.Second // extra wait of every next candidate in the plan
	foAgentGrace   = 5 * time.Minute  // standby: agents need time to switch to it
)

// foAllowLoopback: tests run the server and the workstations on one computer.
var foAllowLoopback = false

// foPeer is a workstation as seen by the main server.
type foPeer struct {
	UserID     string    `json:"userId"`
	Name       string    `json:"name"` // name of the workstation on the server
	Host       string    `json:"host"` // computer name
	Addrs      []string  `json:"addrs"`
	Port       int       `json:"port"`
	Version    string    `json:"version"`
	CanStandby bool      `json:"canStandby"`
	Listening  bool      `json:"listening"`
	ListenErr  string    `json:"listenErr,omitempty"`
	Hello      time.Time `json:"hello"`
	ReplicaAt  time.Time `json:"replicaAt,omitempty"`
	HostsOK    int       `json:"hostsOk"`
	HostsTotal int       `json:"hostsTotal"`
	HostsMs    float64   `json:"hostsMs,omitempty"`

	// computed by the server
	AgentsOK    int     `json:"agentsOk"`
	AgentsTotal int     `json:"agentsTotal"`
	AgentsMs    float64 `json:"agentsMs,omitempty"`
	AgentAddr   string  `json:"agentAddr,omitempty"` // the address most agents reach
	Score       float64 `json:"score"`
	Rank        int     `json:"rank"`          // 1 = the first standby; 0 = not a candidate
	Why         string  `json:"why,omitempty"` // why it is not a candidate
}

// PlanEntry is a standby candidate in the order of preference.
type PlanEntry struct {
	UserID string   `json:"userId"`
	Name   string   `json:"name"`
	Host   string   `json:"host"`
	Addrs  []string `json:"addrs"`
	Port   int      `json:"port"`
	Rank   int      `json:"rank"`
	Score  float64  `json:"score"`
}

// foReturnInfo describes the last period of work of a standby server.
type foReturnInfo struct {
	Standby   string    `json:"standby"`
	From      time.Time `json:"from"`
	To        time.Time `json:"to"`
	Incidents int       `json:"incidents"`
	Events    int       `json:"events"`
	Agents    int       `json:"agents"`
	At        time.Time `json:"at"`
}

type foServer struct {
	Peers map[string]*foPeer `json:"peers"`
	Last  *foReturnInfo      `json:"last,omitempty"`
	plan  []PlanEntry
}

// foTarget is a host of a client the workstations check to measure their
// channel to the clients.
type foTarget struct {
	Address string `json:"address"`
	Ping    bool   `json:"ping,omitempty"`
	Ports   []int  `json:"ports,omitempty"`
}

func (a *App) loadFailover() {
	a.foSrv = &foServer{Peers: map[string]*foPeer{}}
	b, err := os.ReadFile(filepath.Join(a.dir, "failover.json"))
	if err != nil {
		return
	}
	var f foServer
	if json.Unmarshal(b, &f) == nil && f.Peers != nil {
		a.foSrv.Peers, a.foSrv.Last = f.Peers, f.Last
	}
	a.computePlanLocked(time.Now())
}

func (a *App) saveFailoverLocked() {
	if a.foSrv == nil {
		return
	}
	b, err := json.MarshalIndent(a.foSrv, "", " ")
	if err == nil {
		writeFileAtomic(filepath.Join(a.dir, "failover.json"), b)
	}
}

func (a *App) failoverEnabledLocked() bool {
	s := a.data.Settings
	return !s.FailoverOff && s.RemoteAllow && len(s.RemoteUsers) > 0 && a.standby == nil && a.foSrv != nil
}

func (a *App) remoteUserByID(id string) *RemoteUser {
	for i := range a.data.Settings.RemoteUsers {
		if a.data.Settings.RemoteUsers[i].ID == id {
			return &a.data.Settings.RemoteUsers[i]
		}
	}
	return nil
}

// computePlanLocked scores the workstations and ranks the candidates.
func (a *App) computePlanLocked(now time.Time) {
	f := a.foSrv
	if f == nil {
		return
	}
	s := a.data.Settings
	var cand []*foPeer
	for id, p := range f.Peers {
		u := a.remoteUserByID(id)
		if u == nil {
			delete(f.Peers, id)
			continue
		}
		p.Name = u.Name
		p.AgentsOK, p.AgentsTotal, p.AgentsMs, p.AgentAddr, p.Rank, p.Why = 0, 0, 0, "", 0, ""
		// agents: the latest check of this candidate by every agent online
		addrs := map[string]int{}
		var ms float64
		for _, r := range a.agents {
			if r.isVirtual() || r.Report == nil || now.Sub(r.LastSeen) > time.Duration(s.AgentOfflineMin)*time.Minute {
				continue
			}
			for _, cr := range r.Report.CandResults {
				if cr.ID != id || now.Sub(cr.At) > 2*time.Hour {
					continue
				}
				p.AgentsTotal++
				if cr.OK {
					p.AgentsOK++
					ms += cr.Ms
					if u, err := url.Parse(cr.URL); err == nil {
						addrs[u.Hostname()]++
					}
				}
			}
		}
		if p.AgentsOK > 0 {
			p.AgentsMs = ms / float64(p.AgentsOK)
		}
		best := 0
		for ad, n := range addrs {
			if n > best || (n == best && ad < p.AgentAddr) {
				p.AgentAddr, best = ad, n
			}
		}
		p.Score = foScore(p)
		switch {
		case u.Role != "full":
			p.Why = "роль «только просмотр»"
		case !p.CanStandby:
			p.Why = "резервный режим выключен на этом рабочем месте"
		case now.Sub(p.Hello) > foPeerStale:
			p.Why = "не выходит на связь с " + p.Hello.Local().Format("02.01 15:04")
		case p.ReplicaAt.IsZero() || now.Sub(p.ReplicaAt) > foReplicaStale:
			p.Why = "нет свежей копии данных"
		case !p.Listening:
			p.Why = "порт " + strconv.Itoa(p.Port) + " не открыт: " + p.ListenErr
		case len(p.Addrs) == 0:
			p.Why = "неизвестен адрес"
		default:
			cand = append(cand, p)
		}
	}
	sort.Slice(cand, func(i, j int) bool {
		x, y := cand[i], cand[j]
		if x.Score != y.Score {
			return x.Score > y.Score
		}
		if mx, my := foLatency(x), foLatency(y); mx != my {
			return mx < my
		}
		return x.UserID < y.UserID
	})
	f.plan = f.plan[:0]
	for i, p := range cand {
		p.Rank = i + 1
		addrs := p.Addrs
		if p.AgentAddr != "" {
			addrs = append([]string{p.AgentAddr}, without(p.Addrs, p.AgentAddr)...)
		}
		f.plan = append(f.plan, PlanEntry{UserID: p.UserID, Name: p.Name, Host: p.Host, Addrs: addrs, Port: p.Port, Rank: p.Rank, Score: p.Score})
	}
}

// foScore: agents reaching the workstation weigh 70%, hosts it reaches 30%.
func foScore(p *foPeer) float64 {
	var ag, ho float64 = -1, -1
	if p.AgentsTotal > 0 {
		ag = float64(p.AgentsOK) / float64(p.AgentsTotal)
	}
	if p.HostsTotal > 0 {
		ho = float64(p.HostsOK) / float64(p.HostsTotal)
	}
	var sc float64
	switch {
	case ag >= 0 && ho >= 0:
		sc = 70*ag + 30*ho
	case ag >= 0:
		sc = 100 * ag
	case ho >= 0:
		sc = 100 * ho
	default:
		sc = 50
	}
	return float64(int(sc*10+0.5)) / 10
}

func foLatency(p *foPeer) float64 {
	switch {
	case p.AgentsOK > 0:
		return p.AgentsMs
	case p.HostsOK > 0:
		return p.HostsMs
	}
	return 1e9
}

func without(list []string, x string) []string {
	var out []string
	for _, v := range list {
		if v != x {
			out = append(out, v)
		}
	}
	return out
}

func (a *App) agentScheme() string {
	if a.data.Settings.AgentTLS {
		return "https"
	}
	return "http"
}

func joinURL(scheme, addr string, port int) string {
	return scheme + "://" + net.JoinHostPort(addr, strconv.Itoa(port))
}

// failoverForAgentLocked fills the failover part of the reply to an agent.
func (a *App) failoverForAgentLocked(rec *AgentRec, reply *report.Reply) {
	if !a.failoverEnabledLocked() {
		if a.standby == nil && a.foSrv != nil {
			reply.FailoverSet = true // switched off: agents forget the standby servers
		}
		return
	}
	scheme := a.agentScheme()
	mine := map[string]string{}
	if rec.Report != nil {
		for _, cr := range rec.Report.CandResults {
			if cr.OK && cr.URL != "" {
				mine[cr.ID] = cr.URL
			}
		}
	}
	reply.FailoverSet = true
	reply.Failover = []string{}
	for _, pe := range a.foSrv.plan {
		if len(reply.Failover) >= 3 {
			break
		}
		u := mine[pe.UserID]
		if u == "" && len(pe.Addrs) > 0 {
			u = joinURL(scheme, pe.Addrs[0], pe.Port)
		}
		if u != "" {
			reply.Failover = append(reply.Failover, u)
		}
	}
	// every workstation with an open port is checked, also not ranked yet
	ids := make([]string, 0, len(a.foSrv.Peers))
	for id := range a.foSrv.Peers {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		p := a.foSrv.Peers[id]
		if !p.Listening || len(p.Addrs) == 0 || time.Since(p.Hello) > foPeerStale || len(reply.Candidates) >= foMaxPeers {
			continue
		}
		c := report.Candidate{ID: id, Name: p.Name}
		for i, ad := range p.Addrs {
			if i >= 4 {
				break
			}
			c.URLs = append(c.URLs, joinURL(scheme, ad, p.Port))
		}
		reply.Candidates = append(reply.Candidates, c)
	}
}

// foTargetsLocked picks hosts of the clients (round robin over the clients)
// for the workstations to check.
func (a *App) foTargetsLocked(now time.Time) []foTarget {
	var per [][]foTarget
	for _, c := range a.data.Clients {
		if c.IsPaused(now) {
			continue
		}
		var l []foTarget
		for _, h := range c.Hosts {
			if !h.Enabled || h.Conn == "agent" {
				continue
			}
			addr := h.Address
			if (h.Conn == "vpn" || addr == "") && h.VPNIP != "" {
				addr = h.VPNIP
			}
			if addr = strings.TrimSpace(addr); addr == "" {
				continue
			}
			t := foTarget{Address: addr, Ping: h.Ping}
			ports := parsePorts(h.TCPPorts)
			if len(ports) > 2 {
				ports = ports[:2]
			}
			t.Ports = ports
			if !t.Ping && len(t.Ports) == 0 {
				t.Ping = true
			}
			l = append(l, t)
		}
		if len(l) > 0 {
			per = append(per, l)
		}
	}
	var out []foTarget
	for i := 0; len(out) < foMaxTargets; i++ {
		added := false
		for _, l := range per {
			if i < len(l) && len(out) < foMaxTargets {
				out = append(out, l[i])
				added = true
			}
		}
		if !added {
			break
		}
	}
	return out
}

// foHello is what a workstation reports every minute.
type foHello struct {
	Host       string    `json:"host"`
	Addrs      []string  `json:"addrs"`
	Port       int       `json:"port"`
	Version    string    `json:"version"`
	CanStandby bool      `json:"canStandby"`
	Listening  bool      `json:"listening"`
	ListenErr  string    `json:"listenErr,omitempty"`
	ReplicaAt  time.Time `json:"replicaAt,omitempty"`
	HostsOK    int       `json:"hostsOk"`
	HostsTotal int       `json:"hostsTotal"`
	HostsMs    float64   `json:"hostsMs,omitempty"`
}

// foHelloReply is the answer of the server: the plan and what to check.
type foHelloReply struct {
	Enabled    bool        `json:"enabled"`
	Why        string      `json:"why,omitempty"` // why the feature does not work
	ServerName string      `json:"serverName"`
	Plan       []PlanEntry `json:"plan"`
	Rank       int         `json:"rank"`
	NotWhy     string      `json:"notWhy,omitempty"` // why this workstation is not a candidate
	Targets    []foTarget  `json:"targets,omitempty"`
	Key        string      `json:"key,omitempty"` // secret for the status requests between workstations
	AgentPort  int         `json:"agentPort"`
	TLS        bool        `json:"tls"`
	UserID     string      `json:"userId"`   // this workstation on the server
	AfterSec   int         `json:"afterSec"` // silence of the server before a takeover
}

// apiFailover serves /api/failover/* for the workstations.
func (a *App) apiFailover(w http.ResponseWriter, r *http.Request, sub string) {
	uid := r.Header.Get("X-NM-UID")
	role := r.Header.Get("X-NM-Role")
	if a.standby != nil && sub != "return" {
		writeErr(w, 409, "это резервный сервер — копия данных и план берутся только с основного сервера")
		return
	}
	if uid == "" {
		writeErr(w, 400, "запрос доступен только рабочим местам Zentrix CSL")
		return
	}
	switch {
	case sub == "hello" && r.Method == "POST":
		var req foHello
		if err := readJSON(r, &req); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		now := time.Now()
		host, _ := os.Hostname()
		a.mu.Lock()
		if a.foSrv == nil {
			a.foSrv = &foServer{Peers: map[string]*foPeer{}}
		}
		if a.data.Settings.FailoverKey == "" {
			a.data.Settings.FailoverKey = newKey() + newKey()
			a.requestSave()
		}
		p := a.foSrv.Peers[uid]
		if p == nil {
			p = &foPeer{UserID: uid}
			a.foSrv.Peers[uid] = p
		}
		wasCand := p.Rank > 0
		p.Host, p.Addrs, p.Port, p.Version = trimRunes(req.Host, 64), cleanAddrs(req.Addrs), req.Port, trimRunes(req.Version, 32)
		p.CanStandby, p.Listening, p.ListenErr = req.CanStandby, req.Listening, trimRunes(req.ListenErr, 200)
		p.ReplicaAt, p.HostsOK, p.HostsTotal, p.HostsMs, p.Hello = req.ReplicaAt, req.HostsOK, req.HostsTotal, req.HostsMs, now
		if p.Port <= 0 {
			p.Port = a.data.Settings.AgentPort
		}
		a.computePlanLocked(now)
		if !wasCand && p.Rank > 0 {
			a.logLocked("info", "", "Резервный сервер: готово рабочее место «"+p.Name+"»", fmt.Sprintf("Компьютер %s, очередь %d, оценка канала %.0f из 100", p.Host, p.Rank, p.Score))
		}
		s := a.data.Settings
		resp := foHelloReply{Enabled: a.failoverEnabledLocked(), ServerName: host, Plan: a.foSrv.plan, Rank: p.Rank, NotWhy: p.Why,
			AgentPort: s.AgentPort, TLS: s.AgentTLS, UserID: uid, AfterSec: s.FailoverAfterSec}
		if resp.AfterSec <= 0 {
			resp.AfterSec = foDefaultAfter
		}
		if s.FailoverOff {
			resp.Why = "резервный сервер выключен в настройках основного сервера"
		}
		if resp.Plan == nil {
			resp.Plan = []PlanEntry{}
		}
		if role == "full" {
			resp.Key = s.FailoverKey
			resp.Targets = a.foTargetsLocked(now)
		}
		a.saveFailoverLocked()
		a.mu.Unlock()
		writeJSON(w, resp)
	case sub == "replica" && r.Method == "GET":
		if role != "full" {
			writeErr(w, 403, "копия данных выдаётся только рабочим местам с полным доступом")
			return
		}
		b, err := a.buildReplica()
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(b)))
		w.Write(b)
	case sub == "return" && r.Method == "POST":
		if role != "full" {
			writeErr(w, 403, "недостаточно прав")
			return
		}
		var hb handback
		zr, err := gzip.NewReader(io.LimitReader(r.Body, 200<<20))
		if err == nil {
			err = json.NewDecoder(io.LimitReader(zr, 500<<20)).Decode(&hb)
		}
		if err != nil {
			writeErr(w, 400, "неверные данные резервного сервера: "+err.Error())
			return
		}
		info := a.mergeHandback(&hb)
		writeJSON(w, info)
	default:
		writeErr(w, 404, "not found")
	}
}

func cleanAddrs(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] || len(out) >= 8 {
			continue
		}
		if ip := net.ParseIP(s); ip != nil && ((ip.IsLoopback() && !foAllowLoopback) || ip.IsUnspecified()) {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// replicaPayload is the copy of the server data for a workstation.
type replicaPayload struct {
	Version   int             `json:"version"`
	App       string          `json:"app"`
	Server    string          `json:"server"`
	Created   time.Time       `json:"created"`
	Data      *dataFile       `json:"data"`
	Agents    []*AgentRec     `json:"agents"`
	Incidents []*Incident     `json:"incidents"`
	Lan       json.RawMessage `json:"lan,omitempty"`
	Routers   json.RawMessage `json:"routers,omitempty"`
	CertPEM   []byte          `json:"certPem,omitempty"`
	KeyPEM    []byte          `json:"keyPem,omitempty"`
}

// buildReplica returns gzip(JSON) of the data needed to take over. The
// secrets are in plain text: the transfer is protected by TLS with the
// pinned certificate, the workstation encrypts them with DPAPI on its disk.
func (a *App) buildReplica() ([]byte, error) {
	certPEM, _ := os.ReadFile(filepath.Join(a.dir, "agent-cert.pem"))
	keyPEM, _ := os.ReadFile(filepath.Join(a.dir, "agent-key.pem"))
	host, _ := os.Hostname()
	p := replicaPayload{Version: 1, App: "Zentrix CSL " + version.Version, Server: host, Created: time.Now().UTC(), CertPEM: certPEM, KeyPEM: keyPEM}
	a.mu.RLock()
	s := a.data.Settings
	if s.FailoverOff {
		a.mu.RUnlock()
		return nil, fmt.Errorf("резервный сервер выключен в настройках основного сервера")
	}
	if !s.AgentTLS {
		a.mu.RUnlock()
		return nil, fmt.Errorf("на сервере выключен TLS для порта агентов — копия данных с паролями по незашифрованному каналу не передаётся")
	}
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		a.mu.RUnlock()
		return nil, fmt.Errorf("сертификат сервера ещё не создан")
	}
	cut := time.Now().AddDate(0, 0, -60)
	for _, in := range a.incidents {
		if in.End == nil || in.Start.After(cut) {
			p.Incidents = append(p.Incidents, in)
		}
	}
	p.Data = a.data
	for _, r := range a.agents {
		p.Agents = append(p.Agents, r)
	}
	p.Lan, _ = a.lanJSONLocked()
	p.Routers, _ = json.Marshal(a.routers)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	err := json.NewEncoder(zw).Encode(&p)
	a.mu.RUnlock()
	zw.Close()
	if err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// handback is what a standby server returns to the main one.
type handback struct {
	Standby   string      `json:"standby"` // workstation name
	Host      string      `json:"host"`
	From      time.Time   `json:"from"`
	To        time.Time   `json:"to"`
	Incidents []*Incident `json:"incidents"`
	Events    []LogEvent  `json:"events"`
	Agents    []*AgentRec `json:"agents"`
}

// mergeHandback takes over what happened while a standby worked.
func (a *App) mergeHandback(hb *handback) *foReturnInfo {
	now := time.Now()
	info := &foReturnInfo{Standby: hb.Standby, From: hb.From, To: hb.To, At: now}
	a.mu.Lock()
	byID := map[string]*Incident{}
	for _, in := range a.incidents {
		byID[in.ID] = in
	}
	for _, in := range hb.Incidents {
		if in == nil || in.ID == "" {
			continue
		}
		if in.End == nil { // the main server watches it from now on itself
			t := hb.To
			in.End = &t
		}
		if old := byID[in.ID]; old != nil {
			if len(in.Comments) >= len(old.Comments) {
				*old = *in
			}
			continue
		}
		in.Comments = append(in.Comments, Comment{Time: hb.To, Source: "failover", Text: "Зафиксировано резервным сервером «" + hb.Standby + "», пока основной не работал"})
		a.incidents = append(a.incidents, in)
		info.Incidents++
	}
	sort.SliceStable(a.incidents, func(i, j int) bool { return a.incidents[i].Start.Before(a.incidents[j].Start) })
	a.trimIncidentsLocked()
	for _, e := range hb.Events {
		if e.Time.Before(hb.From.Add(-time.Minute)) {
			continue
		}
		e.Message = strings.TrimSpace(e.Message + " [резервный сервер «" + hb.Standby + "»]")
		a.events = append(a.events, e)
		appendEvent(a.dir, e)
		info.Events++
	}
	sort.SliceStable(a.events, func(i, j int) bool { return a.events[i].Time.Before(a.events[j].Time) })
	for _, r := range hb.Agents {
		if r == nil || r.ID == "" {
			continue
		}
		old := a.agents[r.ID]
		if old != nil && !r.LastSeen.After(old.LastSeen) {
			continue
		}
		if old != nil {
			// keep the command log and the event cursors of the main server
			r.Commands = old.Commands
			for _, o := range old.NetOutages { // internet outages seen by either server
				r.NetOutages = mergeOutage(r.NetOutages, o)
			}
			if old.LastEventTime.After(r.LastEventTime) {
				r.LastEventTime = old.LastEventTime
			}
			// security baselines and journal of both servers
			if old.Sec != nil {
				if r.Sec == nil {
					r.Sec = old.Sec
				} else {
					if !r.Sec.AdminsBase && old.Sec.AdminsBase {
						r.Sec.Admins, r.Sec.AdminsBase = old.Sec.Admins, true
					}
					if old.Sec.EventCursor.After(r.Sec.EventCursor) {
						r.Sec.EventCursor = old.Sec.EventCursor
					}
					if old.Sec.CanaryCursor.After(r.Sec.CanaryCursor) {
						r.Sec.CanaryCursor = old.Sec.CanaryCursor
					}
					if old.Sec.LogonCursor.After(r.Sec.LogonCursor) {
						r.Sec.LogonCursor = old.Sec.LogonCursor
					}
					seen := map[string]bool{}
					var j []SecNote
					for _, n := range append(append([]SecNote(nil), old.Sec.Journal...), r.Sec.Journal...) {
						k := n.Time.UTC().Format(time.RFC3339Nano) + n.Text
						if !seen[k] {
							seen[k] = true
							j = append(j, n)
						}
					}
					r.Sec.Journal = j
					sort.SliceStable(r.Sec.Journal, func(i, j int) bool { return r.Sec.Journal[i].Time.Before(r.Sec.Journal[j].Time) })
				}
			}
		}
		a.agents[r.ID] = r
		a.resolveLocked("agent:"+r.ID+":offline", "", true)
		info.Agents++
	}
	if a.foSrv != nil {
		a.foSrv.Last = info
		a.saveFailoverLocked()
	}
	a.logLocked("ok", "", "Резервный сервер «"+hb.Standby+"» вернул роль основному",
		fmt.Sprintf("Работал с %s по %s. Передано: инцидентов %d, записей журнала %d, отчётов агентов %d.",
			hb.From.Local().Format("02.01 15:04"), hb.To.Local().Format("02.01 15:04"), info.Incidents, info.Events, info.Agents))
	tg := a.data.Settings.TelegramEnabled && a.standby == nil
	a.mu.Unlock()
	select {
	case a.incSave <- struct{}{}:
	default:
	}
	a.requestAgentSave()
	if tg {
		go a.sendTelegram(fmt.Sprintf("✅ <b>Основной сервер Zentrix CSL снова работает</b>\nРезервный сервер «%s» работал с %s по %s (%s) и передал данные: инцидентов %d.",
			html.EscapeString(hb.Standby), hb.From.Local().Format("02.01 15:04"), hb.To.Local().Format("15:04"),
			humanDuration(hb.To.Sub(hb.From)), info.Incidents), nil, false)
	}
	log.Printf("failover: данные резервного сервера %s приняты", hb.Standby)
	return info
}

// failoverView is shown in Settings → Server and workstations.
func (a *App) failoverViewLocked() map[string]interface{} {
	s := a.data.Settings
	var peers []*foPeer
	if a.foSrv != nil {
		for _, p := range a.foSrv.Peers {
			pc := *p
			peers = append(peers, &pc)
		}
	}
	sort.Slice(peers, func(i, j int) bool {
		x, y := peers[i], peers[j]
		if (x.Rank > 0) != (y.Rank > 0) {
			return x.Rank > 0
		}
		if x.Rank != y.Rank {
			return x.Rank < y.Rank
		}
		return x.Name < y.Name
	})
	capable, total := 0, 0
	for _, r := range a.agents {
		if r.isVirtual() || r.Report == nil || time.Since(r.LastSeen) > time.Duration(s.AgentOfflineMin)*time.Minute {
			continue
		}
		total++
		if r.Report.FailoverCapable {
			capable++
		}
	}
	var last *foReturnInfo
	if a.foSrv != nil {
		last = a.foSrv.Last
	}
	return map[string]interface{}{"off": s.FailoverOff, "enabled": a.failoverEnabledLocked(), "tls": s.AgentTLS, "peers": peers,
		"agentsCapable": capable, "agentsTotal": total, "last": last}
}
