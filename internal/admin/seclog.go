package admin

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Local security logs of the servers and noise filters (1.0.33):
//   - every agent keeps a log of its security notifications in
//     %ProgramData%\NetMonitorAgent\seclog (agent/seclog.go) for
//     AgentRec.SecLogDays days (0 = Settings.SecLogDays);
//   - Zentrix CSL asks for the log (Reply.SecLog), persists the latest
//     matching answer as a JSON snapshot under seclogs/, and restores it at startup;
//   - noise filters (Settings.SecFilters) are sent to the agents of their
//     scope: the agent does not report hidden notifications (no alerts, no
//     journal) but writes them to its local log marked as hidden. Zentrix CSL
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
				traffic := trafficAlert(al)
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

// secLogSnapshot is the durable copy of the latest journal response from an
// agent. It deliberately stores only the latest response, not an audit archive.
type secLogSnapshot struct {
	AgentID    string             `json:"agentId"`
	ClientID   string             `json:"clientId,omitempty"`
	ReceivedAt time.Time          `json:"receivedAt"`
	Data       *report.SecLogData `json:"data"`
}

// takeSecLogLocked accepts a matching agent response: it is shown at once
// and written to seclogs/<agent>.json in the background. The caller holds
// a.mu. A disk problem never rejects the agent report: the report also
// carries the monitoring data, and a 503 on every report would make a
// healthy server look offline while the disk is full. The write error is
// shown on the agent page instead («журнал получен, но не сохранён»).
func (a *App) takeSecLogLocked(rec *AgentRec, r *report.Report, now time.Time) {
	if rec == nil || r == nil || r.SecLog == nil {
		return
	}
	data := r.SecLog
	r.SecLog = nil
	if rec.secLogReq == nil || data.ID == "" || data.ID != rec.secLogReq.ID {
		return // a stale or foreign response must not complete the request
	}
	if data.Error != "" {
		rec.secLogErr = trimRunes(data.Error, 500)
		return
	}
	if data.Entries == nil {
		data.Entries = []report.SecLogEntry{}
	}
	if len(data.Entries) > secLogFetchMax*2 {
		data.Entries = data.Entries[:secLogFetchMax*2]
		data.Truncated = true
	}
	rec.secLog, rec.secLogAt, rec.secLogReq, rec.secLogErr = data, now.UTC(), nil, ""
	if rec.ID == "" || rec.ID == "." || filepath.Base(rec.ID) != rec.ID {
		return // never a path outside seclogs/
	}
	b, err := json.Marshal(secLogSnapshot{AgentID: rec.ID, ClientID: rec.ClientID, ReceivedAt: now.UTC(), Data: data})
	if err != nil {
		rec.secLogErr = "журнал получен, но не сохранён на диск: " + trimRunes(err.Error(), 200)
		return
	}
	id, at := rec.ID, now.UTC()
	a.secLogWrites.Add(1)
	go func() {
		defer a.secLogWrites.Done()
		a.secLogWriteMu.Lock() // one writer: an older answer never replaces a newer one
		err := writeSecLogSnapshotAtomic(filepath.Join(a.dir, "seclogs", id+".json"), b)
		a.secLogWriteMu.Unlock()
		if err == nil {
			return
		}
		log.Printf("seclog: snapshot of %s not saved: %v", id, err)
		a.mu.Lock()
		if r := a.agents[id]; r != nil && r.secLogAt.Equal(at) {
			r.secLogErr = "журнал получен, но не сохранён на диск: " + trimRunes(err.Error(), 200)
		}
		a.mu.Unlock()
	}()
}

// loadSecLogSnapshot restores the latest saved journal response at startup.
func (a *App) loadSecLogSnapshot(rec *AgentRec) {
	if rec == nil || rec.ID == "" || filepath.Base(rec.ID) != rec.ID || rec.ID == "." {
		return
	}
	path := filepath.Join(a.dir, "seclogs", rec.ID+".json")
	b, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("seclog: cannot read snapshot for %s: %v", rec.ID, err)
		}
		return
	}
	var snapshot secLogSnapshot
	if err := json.Unmarshal(b, &snapshot); err != nil {
		log.Printf("seclog: invalid snapshot for %s: %v", rec.ID, err)
		return
	}
	if snapshot.AgentID != rec.ID || snapshot.Data == nil {
		log.Printf("seclog: snapshot identity/data mismatch for %s", rec.ID)
		return
	}
	if snapshot.ClientID != "" && rec.ClientID != "" && snapshot.ClientID != rec.ClientID {
		log.Printf("seclog: snapshot client mismatch for %s", rec.ID)
		return
	}
	rec.secLog = snapshot.Data
	rec.secLogAt = snapshot.ReceivedAt
}

// writeSecLogSnapshotAtomic writes a private snapshot through a unique
// temporary file in the destination directory. Sync and close errors are
// treated as failures; the previous snapshot is kept until rename succeeds.
func writeSecLogSnapshotAtomic(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".seclog-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if err = f.Chmod(0600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err = f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	return nil
}
