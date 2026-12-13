package admin

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Local security logs of the servers and noise filters (1.0.33):
//   - every agent keeps a log of its security notifications in
//     %ProgramData%\NetMonitorAgent\seclog (agent/seclog.go) for
//     AgentRec.SecLogDays days (0 = Settings.SecLogDays);
//   - NetMonitor asks for the log (Reply.SecLog) and shows the answer
//     (Report.SecLog) on the agent page; it is kept in memory only;
//   - noise filters (Settings.SecFilters) are sent to the agents of their
//     scope: the agent does not report hidden notifications (no alerts, no
//     journal) but writes them to its local log marked as hidden. NetMonitor
//     applies the same filters to reports of older agents.

const (
	minSecLogAgent  = "1.0.33"
	secLogResend    = 90 * time.Second // the request is repeated until answered
	secLogExpire    = 15 * time.Minute // an unanswered request is dropped
	secLogMaxDays   = 3650
	secLogFetchMax  = 2000
	maxSecFilters   = 300
	secFilterMaxLen = 200
)

func secLogDays(s Settings) int {
	if s.SecLogDays <= 0 {
		return report.DefaultSecLogDays
	}
	return s.SecLogDays
}

// secLogKeepFor: the retention of the log of one server.
func secLogKeepFor(rec *AgentRec, s Settings) int {
	if rec != nil && rec.SecLogDays > 0 {
		return rec.SecLogDays
	}
	return secLogDays(s)
}

// secFiltersFor: the filters whose scope covers the agent.
func secFiltersFor(rec *AgentRec, s Settings) []report.SecFilter {
	out := []report.SecFilter{}
	for _, f := range s.SecFilters {
		if secFilterApplies(f, rec) {
			out = append(out, report.SecFilter{ID: f.ID, Kind: f.Kind, Match: f.Match, Note: f.Note})
		}
	}
	return out
}

func secFilterApplies(f report.SecFilter, rec *AgentRec) bool {
	switch {
	case f.Scope == "" || f.Scope == "all":
		return true
	case rec == nil:
		return false
	case strings.HasPrefix(f.Scope, "client:"):
		return rec.ClientID != "" && f.Scope == "client:"+rec.ClientID
	case strings.HasPrefix(f.Scope, "agent:"):
		return f.Scope == "agent:"+rec.ID
	}
	return false
}

func agentSupportsSecLog(rec *AgentRec) bool {
	if rec == nil || rec.Report == nil {
		return false
	}
	v := rec.Report.AgentVersion
	return v == "" || v == "dev" || strings.HasPrefix(v, "0.0.0") || !versionLess(v, minSecLogAgent)
}

// secLogReplyLocked: the pending request for the reply to the agent.
func (a *App) secLogReplyLocked(rec *AgentRec, now time.Time) *report.SecLogRequest {
	q := rec.secLogReq
	if q == nil {
		return nil
	}
	if now.Sub(rec.secLogReqAt) > secLogExpire {
		rec.secLogReq = nil
		rec.secLogErr = "агент не прислал журнал за " + humanDuration(secLogExpire) + " — возможно, он старее " + minSecLogAgent + " или не на связи"
		return nil
	}
	if !rec.secLogSentAt.IsZero() && now.Sub(rec.secLogSentAt) < secLogResend {
		return nil
	}
	rec.secLogSentAt = now
	c := *q
	return &c
}

// takeSecLogLocked stores the log sent by the agent (not kept in agents.json).
func (a *App) takeSecLogLocked(rec *AgentRec, r *report.Report, now time.Time) {
	d := r.SecLog
	r.SecLog = nil
	if d == nil || rec.secLogReq == nil || d.ID != rec.secLogReq.ID {
		return
	}
	if d.Entries == nil {
		d.Entries = []report.SecLogEntry{}
	}
	if len(d.Entries) > secLogFetchMax*2 {
		d.Entries, d.Truncated = d.Entries[:secLogFetchMax*2], true
	}
	rec.secLog, rec.secLogAt, rec.secLogReq, rec.secLogErr = d, now, nil, ""
}

// GET/POST agents/{id}/seclog: the local security log of the server.
func (a *App) apiAgentSecLog(w http.ResponseWriter, r *http.Request, id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	rec := a.agents[id]
	if rec == nil || rec.Source != "" {
		writeErr(w, 404, "агент не найден")
		return
	}
	now := time.Now()
	if r.Method == "POST" {
		var req struct {
			Days   int  `json:"days"`
			Hidden bool `json:"hidden"`
		}
		if err := readJSON(r, &req); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		if !agentSupportsSecLog(rec) {
			writeErr(w, 400, "журнал безопасности на сервере ведут агенты "+minSecLogAgent+" и новее — обновите агента (кнопка «Обновить агента»)")
			return
		}
		if req.Days <= 0 {
			req.Days = 7
		}
		if req.Days > secLogMaxDays {
			req.Days = secLogMaxDays
		}
		rec.secLogReq = &report.SecLogRequest{ID: newID(), Days: req.Days, Hidden: req.Hidden, Max: secLogFetchMax}
		rec.secLogReqAt, rec.secLogSentAt, rec.secLogErr = now, time.Time{}, ""
	}
	out := map[string]interface{}{
		"pending":  rec.secLogReq != nil,
		"keepDays": secLogKeepFor(rec, a.data.Settings),
		"own":      rec.SecLogDays,
		"default":  secLogDays(a.data.Settings),
		"interval": a.agentIntervalLocked(rec),
		"error":    rec.secLogErr,
	}
	if rec.secLogReq != nil {
		out["requestedAt"], out["days"], out["hidden"] = rec.secLogReqAt, rec.secLogReq.Days, rec.secLogReq.Hidden
	}
	if rec.secLog != nil {
		out["data"], out["receivedAt"] = rec.secLog, rec.secLogAt
	}
	writeJSON(w, out)
}

// agentIntervalLocked: seconds between the reports of the agent (for the
// «wait for the next report» hint).
func (a *App) agentIntervalLocked(rec *AgentRec) int {
	return a.data.Settings.AgentInterval
}

// POST agents/{id}/seclog-days {days}: the retention of this server
// (0 = the common setting).
func (a *App) apiAgentSecLogDays(w http.ResponseWriter, r *http.Request, id string) {
	var req struct {
		Days int `json:"days"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Days < 0 || req.Days > secLogMaxDays {
		writeErr(w, 400, fmt.Sprintf("срок хранения — от 1 до %d дней (0 — как в общих настройках)", secLogMaxDays))
		return
	}
	a.mu.Lock()
	rec := a.agents[id]
	if rec == nil || rec.Source != "" {
		a.mu.Unlock()
		writeErr(w, 404, "агент не найден")
		return
	}
	if rec.SecLogDays != req.Days {
		rec.SecLogDays = req.Days
		a.logLocked("info", rec.ClientID, a.agentTitle(rec)+": срок хранения журнала безопасности на сервере — "+
			fmt.Sprintf("%d дн.", secLogKeepFor(rec, a.data.Settings)), "Агент применит его со следующим отчётом и удалит более старые записи.")
	}
	keep := secLogKeepFor(rec, a.data.Settings)
	a.mu.Unlock()
	a.requestAgentSave()
	writeJSON(w, map[string]interface{}{"ok": true, "keepDays": keep})
}

// security/filters: GET the list, POST {kind, match, note, scope} adds,
// DELETE security/filters/{id} removes.
func (a *App) apiSecFilters(w http.ResponseWriter, r *http.Request, seg []string) {
	switch {
	case len(seg) == 2 && r.Method == "GET":
		a.mu.RLock()
		list := append([]report.SecFilter{}, a.data.Settings.SecFilters...)
		a.mu.RUnlock()
		writeJSON(w, map[string]interface{}{"filters": list, "kinds": report.SecFilterKinds})
	case len(seg) == 2 && r.Method == "POST":
		var f report.SecFilter
		if err := readJSON(r, &f); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		f.Kind = strings.TrimSpace(f.Kind)
		f.Match = cleanFilterText(f.Match)
		f.Note = cleanFilterText(f.Note)
		f.Scope = strings.TrimSpace(f.Scope)
		if f.Scope == "" {
			f.Scope = "all"
		}
		if !report.SecFilterKindOK(f.Kind, f.Match) {
			writeErr(w, 400, "для этого вида уведомлений укажите, что именно скрывать (адрес, учётную запись, имя службы, путь…): скрыть их все нельзя")
			return
		}
		who, _ := url.QueryUnescape(r.Header.Get("X-NM-User"))
		a.mu.Lock()
		if msg := a.checkFilterScopeLocked(f.Scope); msg != "" {
			a.mu.Unlock()
			writeErr(w, 400, msg)
			return
		}
		if len(a.data.Settings.SecFilters) >= maxSecFilters {
			a.mu.Unlock()
			writeErr(w, 400, fmt.Sprintf("фильтров уже %d — удалите ненужные", maxSecFilters))
			return
		}
		for _, x := range a.data.Settings.SecFilters {
			if x.Kind == f.Kind && strings.EqualFold(x.Match, f.Match) && x.Scope == f.Scope {
				a.mu.Unlock()
				writeErr(w, 400, "такой фильтр уже есть")
				return
			}
		}
		f.ID, f.By, f.Created = newID(), who, time.Now().UTC()
		a.data.Settings.SecFilters = append(a.data.Settings.SecFilters, f)
		a.logLocked("info", a.filterClientLocked(f.Scope), "Фильтр уведомлений безопасности: скрывать «"+secKindText(f.Kind)+"» "+orDash(f.Match),
			"Где: "+a.filterScopeText(f.Scope)+". "+f.Note)
		// уже активные тревоги с этим текстом (например, «это бэкапы» — IP
		// подтверждён вручную) гасим сразу, тихо: фильтр действует и на них.
		// В открытый инцидент расследования пишется комментарий-аудит.
		if ml := strings.ToLower(strings.TrimSpace(f.Match)); ml != "" && strings.Trim(ml, "* \t") != "" {
			scopeClient := a.filterClientLocked(f.Scope)
			commented := false
			for _, al := range a.alerts {
				if !al.Active || (scopeClient != "" && al.ClientID != scopeClient) {
					continue
				}
				if !strings.Contains(strings.ToLower(al.Title+" "+al.Message), ml) {
					continue
				}
				t := strings.ToLower(al.Title)
				traffic := strings.Contains(al.Key, "anomaly:net") || strings.Contains(al.Key, "anom:snmp") ||
					strings.Contains(t, "трафик") || strings.Contains(t, "сетевая активность")
				a.resolveLocked(al.Key, "фильтр уведомлений: "+f.Note, true)
				if traffic && !commented {
					if in := a.findIncident(al.IncidentID); in != nil {
						in.Comments = append(in.Comments, Comment{Time: time.Now(), Source: "ui",
							Text: trimRunes("Расследование трафика: отмечено как бэкап («"+f.Match+"») — фильтр создан, тревоги на этот адрес больше не появятся.", 2000)})
						for _, x := range a.alerts {
							if x.IncidentID == in.ID {
								x.Comments = in.Comments
							}
						}
						a.requestIncSave()
						commented = true
					}
				}
			}
		}
		a.mu.Unlock()
		a.requestSave()
		writeJSON(w, f)
	case len(seg) == 3 && r.Method == "DELETE":
		a.mu.Lock()
		list := a.data.Settings.SecFilters
		found := false
		for i, f := range list {
			if f.ID == seg[2] {
				a.data.Settings.SecFilters = append(list[:i:i], list[i+1:]...)
				found = true
				a.logLocked("info", a.filterClientLocked(f.Scope), "Фильтр уведомлений безопасности удалён: «"+secKindText(f.Kind)+"» "+orDash(f.Match), "")
				break
			}
		}
		a.mu.Unlock()
		if !found {
			writeErr(w, 404, "фильтр не найден")
			return
		}
		a.requestSave()
		writeJSON(w, map[string]bool{"ok": true})
	default:
		writeErr(w, 404, "not found")
	}
}

func cleanFilterText(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	return trimRunes(strings.TrimSpace(s), secFilterMaxLen)
}

func (a *App) checkFilterScopeLocked(scope string) string {
	switch {
	case scope == "" || scope == "all":
		return ""
	case strings.HasPrefix(scope, "client:"):
		if a.findClient(strings.TrimPrefix(scope, "client:")) == nil {
			return "клиент не найден"
		}
		return ""
	case strings.HasPrefix(scope, "agent:"):
		if rec := a.agents[strings.TrimPrefix(scope, "agent:")]; rec == nil || rec.Source != "" {
			return "агент не найден"
		}
		return ""
	}
	return "неверная область действия фильтра"
}

func (a *App) filterClientLocked(scope string) string {
	if strings.HasPrefix(scope, "client:") {
		return strings.TrimPrefix(scope, "client:")
	}
	if strings.HasPrefix(scope, "agent:") {
		if rec := a.agents[strings.TrimPrefix(scope, "agent:")]; rec != nil {
			return rec.ClientID
		}
	}
	return ""
}

func (a *App) filterScopeText(scope string) string {
	switch {
	case strings.HasPrefix(scope, "client:"):
		return "серверы клиента " + a.clientName(strings.TrimPrefix(scope, "client:"))
	case strings.HasPrefix(scope, "agent:"):
		if rec := a.agents[strings.TrimPrefix(scope, "agent:")]; rec != nil {
			return "сервер " + a.agentTitle(rec)
		}
		return "сервер (удалён)"
	}
	return "все серверы"
}

func secKindText(k string) string {
	switch k {
	case "brute":
		return "подбор паролей"
	case "logon":
		return "удалённые входы"
	case "lockout":
		return "блокировки учётных записей"
	case "user-created":
		return "новые учётные записи"
	case "group-add":
		return "добавление в группы"
	case "log-cleared":
		return "очистка журналов"
	case "av":
		return "находки антивируса"
	case "service":
		return "установка служб"
	case "canary":
		return "контрольные файлы"
	case "threat":
		return "признаки вредоносных программ"
	case "anomaly":
		return "аномалии нагрузки и трафика"
	}
	return k
}
