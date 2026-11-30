package admin

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Which agent record a report belongs to (1.0.18).
//
// Agents ≤ 1.0.17 are keyed by sha1(scope|computer name)[:8] (scope = client
// ID for a client key, "global" for the common key), so two servers with
// the same name merged into one row. Agents 1.0.18+ send MachineID (SMBIOS
// UUID + MachineGuid + instance number, internal/agent/identity.go):
//   - a record with that MachineID is used (its ID never changes, so links,
//     alerts and history stay);
//   - an updated agent adopts its old record (same scope and name, no
//     MachineID yet) — the history is kept;
//   - otherwise a new record with ID sha1("mid|"+MachineID)[:8].
//
// A clone made together with the installed agent has the same MachineID.
// Two computers reporting under one record are told apart by computer name
// and boot time (notePeerLocked); the newer one gets Reply.ResetID and draws
// a new identity. An old agent cannot do that: its reports go to a separate
// record per address, and the event log asks to update the agents.

func shortHash(s string) string {
	sum := sha1.Sum([]byte(s))
	return hex.EncodeToString(sum[:8])
}

// agentIDLocked returns the record ID for the report; reset = the report
// comes from a clone that must draw a new identity (it is not stored).
func (a *App) agentIDLocked(scope, host, remote string, r *report.Report, now time.Time) (id string, reset bool) {
	lhost := strings.ToLower(host)
	legacy := shortHash(scope + "|" + lhost)
	mid := strings.TrimSpace(r.MachineID)
	if mid == "" {
		id = legacy
		if rec := a.agents[legacy]; rec != nil && rec.MachineID != "" {
			// the record was adopted by an updated agent of another computer
			// with the same name: this old agent gets its own record
			id = shortHash("old|" + scope + "|" + lhost)
		}
	} else {
		id = a.machineRecIDLocked(mid, legacy)
		if rec := a.agents[id]; rec != nil && !mayAdopt(rec, scope) {
			// security audit A-06: MachineID is looked up across all keys, so
			// a holder of another key who learned the MachineID (it is shown
			// in the GUI) could take over the record of an agent installed
			// with a client's own key and receive its probes with device
			// passwords. A different key gets a record of its own.
			id = shortHash("mid|" + scope + "|" + mid)
		}
	}
	rec := a.agents[id]
	if rec == nil {
		return id, false
	}
	dup, owner := notePeer(rec, host, r.BootTime, now)
	if !dup {
		return id, false
	}
	rec.DupAt = now
	if now.Sub(rec.dupLogged) >= time.Hour {
		rec.dupLogged = now
		what := "Компьютеру, подключившемуся позже, выдан новый идентификатор — он появится отдельной строкой."
		if mid == "" {
			what = "Агенты старой версии различаются только по имени компьютера: обновите агенты (кнопка «Обновить все агенты») — в 1.0.18 у каждого компьютера свой идентификатор. До обновления второй компьютер показывается отдельной строкой по адресу."
		}
		a.logLocked("warning", rec.ClientID, "Два разных компьютера присылают отчёты как «"+rec.Hostname+"»",
			rec.DupInfo+". Так бывает с одинаковыми именами серверов у разных клиентов или с копией виртуальной машины вместе с установленным агентом. "+what)
	}
	if owner {
		return id, false
	}
	if mid != "" {
		return id, true
	}
	return shortHash("dup|" + scope + "|" + lhost + "|" + remote), false
}

// mayAdopt: may a report sent with the key of scope ("global" or a client
// ID) continue the record rec found by MachineID? Records of agents installed
// with a client's own key belong to that key only; records of agents with the
// common key may move to a client key (the agent was reinstalled with it).
func mayAdopt(rec *AgentRec, scope string) bool {
	if rec.ViaGlobalKey || rec.ClientID == "" {
		return true
	}
	return rec.ClientID == scope
}

func (a *App) machineRecIDLocked(mid, legacy string) string {
	nid := shortHash("mid|" + mid)
	if a.agents[nid] != nil {
		return nid
	}
	for _, rec := range a.agents {
		if rec.MachineID == mid {
			return rec.ID
		}
	}
	if rec := a.agents[legacy]; rec != nil && rec.MachineID == "" && rec.Source == "" {
		return legacy // an updated agent keeps its record and history
	}
	return nid
}

// agentPeer: one computer seen under a record — name and boot time (the
// boot time of two different computers differs; a reboot changes it once,
// a clone makes two of them alternate).
type agentPeer struct {
	host              string
	boot, first, last time.Time
	n                 int
	// order of first/last report: a counter, not the clock (the Windows clock
	// tick is coarse, several reports may share a timestamp)
	firstSeq, lastSeq uint64
}

func absDur(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// notePeer records the sender of a report under rec. dup: two different
// computers are reporting alternately (the older one has reported after the
// newer one appeared, the newer one at least 3 times); owner: this report
// comes from the computer seen first.
func notePeer(rec *AgentRec, host string, boot, now time.Time) (dup, owner bool) {
	if boot.IsZero() {
		return false, true
	}
	kept := rec.peers[:0]
	for _, p := range rec.peers {
		if now.Sub(p.last) <= 15*time.Minute {
			kept = append(kept, p)
		}
	}
	rec.peers = kept
	var cur *agentPeer
	for _, p := range rec.peers {
		if strings.EqualFold(p.host, host) && absDur(p.boot.Sub(boot)) < 2*time.Minute {
			cur = p
			break
		}
	}
	if cur == nil {
		rec.peerSeq++
		cur = &agentPeer{host: host, boot: boot, first: now, firstSeq: rec.peerSeq}
		rec.peers = append(rec.peers, cur)
	}
	rec.peerSeq++
	cur.last, cur.boot, cur.lastSeq = now, boot, rec.peerSeq
	cur.n++
	var first *agentPeer
	for _, p := range rec.peers {
		if first == nil || p.firstSeq < first.firstSeq {
			first = p
		}
	}
	for _, p := range rec.peers {
		if p != first && p.n >= 3 && first.lastSeq > p.firstSeq && now.Sub(first.last) < 10*time.Minute && now.Sub(p.last) < 10*time.Minute {
			dup = true
			rec.DupInfo = fmt.Sprintf("%s (запущен %s) и %s (запущен %s)", first.host, first.boot.Local().Format("02.01.2006 15:04"),
				p.host, p.boot.Local().Format("02.01.2006 15:04"))
		}
	}
	return dup, cur == first
}
