package admin

import (
	"sort"
	"strconv"
	"strings"
	"time"
)

// Rejected agent reports (wrong key, broken JSON): before 1.0.13 the agent
// just stayed «не на связи» and the reason was visible only in its own log.
// Now the server remembers the last attempts per address for 24 hours,
// shows them on the «Агенты» page (/api/state agentInfo.rejected) and writes
// an event once an hour per address.

type rejectedReport struct {
	IP      string    `json:"ip"`
	Host    string    `json:"host,omitempty"`
	Version string    `json:"version,omitempty"`
	Reason  string    `json:"reason"`
	At      time.Time `json:"at"`
	Count   int       `json:"count"`
	logged  time.Time
}

const rejectCert = "агент (или рабочее место) отклонил сертификат этого Zentrix CSL: он установлен с отпечатком другого сервера — Zentrix CSL переустанавливали, перенесли или это резервный сервер"

func (a *App) noteRejectedLocked(ip, host, ver, reason string, now time.Time) {
	if a.rejected == nil {
		a.rejected = map[string]*rejectedReport{}
	}
	// the name and version come from the network before any key check
	host, ver = trimRunes(strings.TrimSpace(host), 100), trimRunes(strings.TrimSpace(ver), 30)
	k := ip + "|" + strings.ToLower(host)
	a.pruneRejectedLocked(now, false)
	r := a.rejected[k]
	if r == nil {
		if len(a.rejected) >= maxRejected { // a scanner on the internet: keep the map small
			a.pruneRejectedLocked(now, true)
		}
		// pentest A-25: random host names within an hour used to grow the
		// map without a limit — the oldest entries give way
		for len(a.rejected) >= maxRejected {
			oldK, oldAt := "", now
			for kk, rr := range a.rejected {
				if oldK == "" || rr.At.Before(oldAt) {
					oldK, oldAt = kk, rr.At
				}
			}
			delete(a.rejected, oldK)
		}
		r = &rejectedReport{IP: ip}
		a.rejected[k] = r
	}
	r.Host, r.Version, r.Reason, r.At = host, ver, reason, now
	r.Count++
	if now.Sub(r.logged) >= time.Hour {
		r.logged = now
		if !a.rejectLogAllowLocked(now) {
			return
		}
		who := host
		if who == "" {
			who = "без имени"
		}
		fix := "проверьте ключ в настройках агента (NetMonitorAgent.exe config --key …) — его можно скопировать в карточке клиента, вкладка «Агент мониторинга»."
		if reason == rejectCert {
			fix = "переустановите агент командой из карточки клиента (вкладка «Агент мониторинга», в ней отпечаток этого сервера) или выполните на сервере клиента NetMonitorAgent.exe config --server АДРЕС без --fp — отпечаток запомнится заново."
		}
		a.logLocked("warning", "", "Отклонён отчёт агента "+who+" ("+ip+")",
			"Причина: "+reason+". Агент не будет на связи, пока это не исправить: "+fix)
	}
}

// maxRejected: entries of the rejected list; maxRejectLogs: events about
// rejected reports per hour (pentest A-25: a flood of reports with random
// host names wrote an event for each into the journal).
const maxRejected, maxRejectLogs = 200, 30

// rejectLogAllowLocked: may one more «Отклонён отчёт агента» event be written
// this hour? The first refused one writes a single summary.
func (a *App) rejectLogAllowLocked(now time.Time) bool {
	if now.Sub(a.rejLogHour) >= time.Hour {
		a.rejLogHour, a.rejLogN = now, 0
	}
	a.rejLogN++
	if a.rejLogN <= maxRejectLogs {
		return true
	}
	if a.rejLogN == maxRejectLogs+1 {
		a.logLocked("warning", "", "Слишком много отклонённых отчётов агентов",
			"За час отклонено больше "+strconv.Itoa(maxRejectLogs)+" разных подключений — возможно, порт агентов сканируют или перебирают ключи. Дальнейшие записи за этот час не пишутся в журнал, список — на странице «Агенты».")
	}
	return false
}

func (a *App) pruneRejectedLocked(now time.Time, force bool) {
	for k, r := range a.rejected {
		if now.Sub(r.At) > 24*time.Hour || (force && now.Sub(r.At) > time.Hour) {
			delete(a.rejected, k)
		}
	}
}

// rejectedListLocked: the attempts of the last 24 hours, newest first; an
// address that later reported successfully under the same name is dropped.
// Read-only: called under a.mu.RLock (old entries are pruned in noteRejectedLocked).
func (a *App) rejectedListLocked(now time.Time) []rejectedReport {
	out := []rejectedReport{}
	for _, r := range a.rejected {
		if now.Sub(r.At) > 24*time.Hour {
			continue
		}
		ok := false
		for _, ag := range a.agents {
			if (strings.EqualFold(ag.Hostname, r.Host) || (r.Host == "" && ag.RemoteAddr == r.IP)) && ag.LastSeen.After(r.At) {
				ok = true
			}
		}
		if !ok {
			out = append(out, *r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	if len(out) > 20 {
		out = out[:20]
	}
	return out
}

// sameHostElsewhereLocked: the same server reports as another agent record
// (installed with another key: another client or the common key). Used to
// explain «агент не на связи» on the client card.
func (a *App) sameHostElsewhereLocked(ag *AgentRec, now time.Time, s Settings) string {
	for _, r := range a.agents {
		if r == ag || r.isVirtual() || !strings.EqualFold(r.Hostname, ag.Hostname) || now.Sub(r.LastSeen) >= agentStale(s) {
			continue
		}
		if ag.MachineID != "" && r.MachineID != "" && !sameComputer(ag, r) {
			// a different computer with the same name (namesake at another client)
			where := "не назначен"
			if c := a.findClient(r.ClientID); c != nil {
				where = "клиент «" + c.Name + "»"
			}
			return "одноимённый сервер " + r.Hostname + " (" + r.RemoteAddr + ", " + where + ") на связи, но это другой компьютер — переносить его не нужно. " +
				"Этот сервер сам не присылает отчёты: на нём выполните NetMonitorAgent.exe status от имени администратора"
		}
		if r.ClientID == "" {
			return "сервер " + r.Hostname + " присылает отчёты как агент «не назначен» (установлен с общим ключом) — привяжите его к клиенту на странице «Агенты»"
		}
		if c := a.findClient(r.ClientID); c != nil && r.ClientID != ag.ClientID {
			return "сервер " + r.Hostname + " присылает отчёты как агент клиента «" + c.Name + "» (установлен с его ключом) — переустановите агент с ключом этого клиента или перенесите его на странице «Агенты»"
		}
	}
	return ""
}
