package agent

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/version"
)

// The local console of an agent («NetMonitorAgent.exe console», console.go)
// runs as a separate process of the administrator on the computer itself. It
// talks to the agent service through files in the agent folder — only
// SYSTEM and the administrators can read and write it (A-12), so whoever can
// use these files could change config.json anyway:
//
//	console-active          touched by a running console every few seconds
//	console-state.json      written by the service while a console runs: the
//	                        main agent's listener, the agents behind it, the
//	                        console commands and their results
//	console-cmd-<id>.json   a command for an agent of the network (console →
//	                        service); the main agent adds it to NetMonitor's
//	                        reply to that agent, so it runs on the agent just
//	                        like a command from NetMonitor (only if remote
//	                        commands are allowed there)
//	console-ev-<id>.json    an action made in the console (console → service),
//	                        sent to the NetMonitor journal with the next report

const (
	consoleActiveFile = "console-active"
	consoleStateFile  = "console-state.json"
	consoleCmdPrefix  = "console-cmd-"
	consoleEvPrefix   = "console-ev-"
	// consoleCmdTTL: a command not taken by its agent within this time is
	// dropped — a reboot must not happen hours later by surprise.
	consoleCmdTTL   = 30 * time.Minute
	consoleKeepDone = 24 * time.Hour
	consoleEvKeep   = 30 * 24 * time.Hour
	consoleEvMax    = 50 // events per report
	// consoleIDPrefix marks the commands of the console among the results
	// an agent sends (NetMonitor shows them as made in the console).
	consoleIDPrefix = "local-"
)

var consoleIDRe = regexp.MustCompile(`^[a-f0-9]{16}$`)

func newConsoleID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// consoleCmd: console-cmd-<id>.json.
type consoleCmd struct {
	ID     string    `json:"id"`
	IP     string    `json:"ip"`
	Action string    `json:"action"`
	Arg    string    `json:"arg,omitempty"`
	At     time.Time `json:"at"`
	User   string    `json:"user,omitempty"`
}

// ConsoleCmdState: a command of the console and what became of it.
// Stage: queued (waits for the next report of the agent), sent (added to the
// reply, the result comes with the following report), done, expired.
type ConsoleCmdState struct {
	ID     string    `json:"id"`
	IP     string    `json:"ip"`
	Host   string    `json:"host,omitempty"`
	Action string    `json:"action"`
	Arg    string    `json:"arg,omitempty"`
	User   string    `json:"user,omitempty"`
	At     time.Time `json:"at"`
	Stage  string    `json:"stage"`
	Sent   time.Time `json:"sent,omitempty"`
	Done   time.Time `json:"done,omitempty"`
	OK     bool      `json:"ok"`
	Output string    `json:"output,omitempty"`
}

// ConsolePeer: an agent of the network that reports through this main agent,
// with a summary of its last report.
type ConsolePeer struct {
	report.RelayPeer
	MachineID       string   `json:"machineId,omitempty"`
	OS              string   `json:"os,omitempty"`
	UptimeSec       int64    `json:"uptimeSec,omitempty"`
	CPU             float64  `json:"cpu"`
	MemPct          float64  `json:"memPct"`
	MinFreePct      float64  `json:"minFreePct"`
	MinFreeDisk     string   `json:"minFreeDisk,omitempty"`
	Stopped         int      `json:"stopped"`
	PendingReboot   bool     `json:"pendingReboot,omitempty"`
	CommandsEnabled bool     `json:"commandsEnabled"`
	Errors          []string `json:"errors"`
	ReportAt        string   `json:"reportAt,omitempty"`
}

// ConsoleState: console-state.json.
type ConsoleState struct {
	At       time.Time             `json:"at"`
	Version  string                `json:"version"`
	Relay    *report.RelayState    `json:"relay"`
	Peers    []ConsolePeer         `json:"peers"`
	Commands []ConsoleCmdState     `json:"commands"`
	Installs []report.InstallState `json:"installs"`
}

// peerReport: the part of a forwarded report the console shows.
type peerReport struct {
	AgentVersion    string                 `json:"agentVersion"`
	Hostname        string                 `json:"hostname"`
	MachineID       string                 `json:"machineId"`
	OS              string                 `json:"os"`
	UptimeSec       int64                  `json:"uptimeSec"`
	CPU             float64                `json:"cpu"`
	MemPct          float64                `json:"memPct"`
	Disks           []report.Disk          `json:"disks"`
	Stopped         []json.RawMessage      `json:"stoppedServices"`
	PendingReboot   bool                   `json:"pendingReboot"`
	CommandsEnabled bool                   `json:"commandsEnabled"`
	CommandResults  []report.CommandResult `json:"commandResults"`
	Errors          []string               `json:"errors"`
	Partial         bool                   `json:"partial"`
}

// parsePeerReport decodes a report as the main agent received it (gzip or
// plain JSON); nil when it cannot be read.
func parsePeerReport(body []byte, gz bool) *peerReport {
	var rd io.Reader = bytes.NewReader(body)
	if gz {
		zr, err := gzip.NewReader(rd)
		if err != nil {
			return nil
		}
		defer zr.Close()
		rd = zr
	}
	var p peerReport
	if err := json.NewDecoder(io.LimitReader(rd, 64<<20)).Decode(&p); err != nil {
		return nil
	}
	return &p
}

// notePeerReport keeps the summary of the report of ip and takes the results
// of the console commands from it.
func (r *relay) notePeerReport(ip string, body []byte, gz bool) {
	p := parsePeerReport(body, gz)
	if p == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.details == nil {
		r.details = map[string]*ConsolePeer{}
	}
	d := r.details[ip]
	if d == nil {
		if len(r.details) >= relayMaxPeers {
			r.details = map[string]*ConsolePeer{}
		}
		d = &ConsolePeer{}
		r.details[ip] = d
	}
	d.Host, d.Version, d.MachineID = trimStr(p.Hostname, 100), trimStr(p.AgentVersion, 30), trimStr(p.MachineID, 80)
	d.CommandsEnabled = p.CommandsEnabled
	d.ReportAt = time.Now().UTC().Format(time.RFC3339)
	if !p.Partial {
		// a partial report has no OS, services or disks: keep the last full one
		d.OS, d.UptimeSec, d.CPU, d.MemPct, d.PendingReboot = trimStr(p.OS, 120), p.UptimeSec, p.CPU, p.MemPct, p.PendingReboot
		d.Stopped = len(p.Stopped)
		d.MinFreePct, d.MinFreeDisk = 0, ""
		for i, dk := range p.Disks {
			if i == 0 || dk.FreePct < d.MinFreePct {
				d.MinFreePct, d.MinFreeDisk = dk.FreePct, trimStr(dk.Mount, 40)
			}
		}
		d.Errors = []string{}
		for _, e := range p.Errors {
			if len(d.Errors) < 5 {
				d.Errors = append(d.Errors, trimStr(e, 200))
			}
		}
	}
	if pr := r.peers[ip]; pr != nil {
		pr.Host, pr.Version = d.Host, d.Version
	}
	for _, res := range p.CommandResults {
		if !strings.HasPrefix(res.ID, consoleIDPrefix) {
			continue
		}
		if c := r.local[strings.TrimPrefix(res.ID, consoleIDPrefix)]; c != nil && c.IP == ip {
			c.Stage, c.Done, c.OK, c.Output = "done", time.Now().UTC(), res.OK, trimStr(res.Output, 2000)
			log.Printf("Локальная консоль: команда %s на %s (%s): ok=%v %s", c.Action, ip, d.Host, res.OK, trimStr(res.Output, 200))
		}
	}
}

// consoleCmdFiles lists the queued console commands (the expired ones are
// removed and remembered as expired).
func (r *relay) consoleCmdFiles(now time.Time) map[string]consoleCmd {
	out := map[string]consoleCmd{}
	paths, _ := filepath.Glob(filepath.Join(Dir(), consoleCmdPrefix+"*.json"))
	for _, p := range paths {
		var c consoleCmd
		b, err := os.ReadFile(p)
		if err != nil || json.Unmarshal(b, &c) != nil || !consoleIDRe.MatchString(c.ID) ||
			filepath.Base(p) != consoleCmdPrefix+c.ID+".json" {
			os.Remove(p)
			continue
		}
		if now.Sub(c.At) > consoleCmdTTL {
			os.Remove(p)
			r.mu.Lock()
			r.remember(c, "expired", "агент не прислал отчёт за 30 минут — команда не отправлена")
			r.mu.Unlock()
			continue
		}
		out[p] = c
	}
	return out
}

// remember records a console command that left the queue (r.mu held).
func (r *relay) remember(c consoleCmd, stage, out string) {
	if r.local == nil {
		r.local = map[string]*ConsoleCmdState{}
	}
	now := time.Now().UTC()
	for id, s := range r.local {
		if now.Sub(s.At) > consoleKeepDone {
			delete(r.local, id)
		}
	}
	host := ""
	if d := r.details[c.IP]; d != nil {
		host = d.Host
	}
	s := &ConsoleCmdState{ID: c.ID, IP: c.IP, Host: host, Action: c.Action, Arg: c.Arg, User: c.User, At: c.At, Stage: stage, Output: out}
	if stage == "sent" {
		s.Sent = now
	} else {
		s.Done = now
	}
	r.local[c.ID] = s
}

// consoleCommands: the console commands queued for ip, added to the reply of
// NetMonitor (returns the reply to send).
func (r *relay) consoleCommands(ip string, reply []byte) []byte {
	r.cmdMu.Lock()
	defer r.cmdMu.Unlock()
	files := r.consoleCmdFiles(time.Now())
	var cmds []report.Command
	var taken []string
	var list []consoleCmd
	for p, c := range files {
		if c.IP == ip {
			cmds = append(cmds, report.Command{ID: consoleIDPrefix + c.ID, Action: c.Action, Arg: c.Arg})
			taken = append(taken, p)
			list = append(list, c)
		}
	}
	if len(cmds) == 0 {
		return reply
	}
	out, ok := injectCommands(reply, cmds)
	if !ok {
		return reply // not a reply of NetMonitor: the commands wait for the next one
	}
	r.mu.Lock()
	for _, c := range list {
		r.remember(c, "sent", "")
		log.Printf("Локальная консоль: команда %s %s передана агенту %s", c.Action, c.Arg, ip)
	}
	r.mu.Unlock()
	for _, p := range taken {
		os.Remove(p)
	}
	return out
}

// injectCommands appends commands to a reply of NetMonitor; the other fields
// stay exactly as NetMonitor sent them (a newer NetMonitor may send fields
// this agent does not know).
func injectCommands(reply []byte, cmds []report.Command) ([]byte, bool) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(reply, &m); err != nil || m == nil {
		return reply, false
	}
	var list []json.RawMessage
	if raw, ok := m["commands"]; ok && string(raw) != "null" {
		if err := json.Unmarshal(raw, &list); err != nil {
			return reply, false
		}
	}
	for _, c := range cmds {
		b, err := json.Marshal(c)
		if err != nil {
			return reply, false
		}
		list = append(list, b)
	}
	raw, err := json.Marshal(list)
	if err != nil {
		return reply, false
	}
	m["commands"] = raw
	out, err := json.Marshal(m)
	if err != nil {
		return reply, false
	}
	return out, true
}

// consoleState: what the service writes for the console.
func (r *relay) consoleState(inst *installer) *ConsoleState {
	now := time.Now()
	r.cmdMu.Lock()
	files := r.consoleCmdFiles(now) // also drops the expired ones
	r.cmdMu.Unlock()
	st := &ConsoleState{At: now.UTC(), Version: version.Version, Relay: r.state(), Peers: []ConsolePeer{},
		Commands: []ConsoleCmdState{}, Installs: []report.InstallState{}}
	r.mu.Lock()
	if st.Relay != nil {
		for _, p := range st.Relay.Peers {
			cp := ConsolePeer{RelayPeer: p, Errors: []string{}}
			if d := r.details[p.IP]; d != nil {
				rp := cp.RelayPeer
				cp = *d
				cp.RelayPeer = rp
				cp.Host, cp.Version = d.Host, d.Version
				cp.Errors = append([]string{}, d.Errors...)
			}
			st.Peers = append(st.Peers, cp)
		}
	}
	for _, c := range r.local {
		st.Commands = append(st.Commands, *c)
	}
	r.mu.Unlock()
	for _, c := range files {
		st.Commands = append(st.Commands, ConsoleCmdState{ID: c.ID, IP: c.IP, Action: c.Action, Arg: c.Arg, User: c.User, At: c.At, Stage: "queued"})
	}
	sort.Slice(st.Commands, func(i, j int) bool { return st.Commands[i].At.After(st.Commands[j].At) })
	if inst != nil {
		var rep report.Report
		inst.attach(&rep)
		if rep.Installs != nil {
			st.Installs = rep.Installs
		}
	}
	return st
}

// consoleActive: a console touched console-active recently.
func consoleActive(now time.Time) bool {
	fi, err := os.Stat(filepath.Join(Dir(), consoleActiveFile))
	return err == nil && now.Sub(fi.ModTime()) < 30*time.Second
}

// consoleBridge (in the service) writes console-state.json while a console
// runs and drops the expired console commands.
func consoleBridge(stop <-chan struct{}, rl *relay, inst *installer) {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	var swept time.Time
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		now := time.Now()
		if consoleActive(now) {
			if b, err := json.Marshal(rl.consoleState(inst)); err == nil {
				writeFileAtomic(filepath.Join(Dir(), consoleStateFile), b, 0o600)
			}
			swept = now
		} else if now.Sub(swept) > time.Minute {
			swept = now
			rl.cmdMu.Lock()
			rl.consoleCmdFiles(now)
			rl.cmdMu.Unlock()
		}
	}
}

// pendingConsoleEvents: the console events to send with the next report and
// their files (removed once NetMonitor has accepted the report).
func pendingConsoleEvents(now time.Time) ([]report.ConsoleEvent, []string) {
	paths, _ := filepath.Glob(filepath.Join(Dir(), consoleEvPrefix+"*.json"))
	sort.Strings(paths)
	var evs []report.ConsoleEvent
	var files []string
	for _, p := range paths {
		var e report.ConsoleEvent
		b, err := os.ReadFile(p)
		if err != nil || json.Unmarshal(b, &e) != nil || !consoleIDRe.MatchString(e.ID) || now.Sub(e.At) > consoleEvKeep {
			os.Remove(p)
			continue
		}
		if len(evs) >= consoleEvMax {
			break
		}
		e.User, e.Text = trimStr(e.User, 100), trimStr(e.Text, 500)
		evs = append(evs, e)
		files = append(files, p)
	}
	return evs, files
}
