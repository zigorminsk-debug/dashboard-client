package admin

// Windows Update (1.0.48): the agents report the missing updates and the
// last installation (report.WinUpdate); Zentrix CSL warns when updates have
// not been installed for WUDays days, lists all computers in «Отчёты» →
// «Обновления Windows» and orders the night installation («wu-install»,
// several computers at once): at the chosen time the agent installs the
// updates and, if allowed, warns the users and restarts the computer. While
// the computer restarts after the updates the «агент не выходит на связь»
// alert waits (wuRebooting).
// GET /api/winupdates?client= — JSON; POST /api/winupdates/install.

import (
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// wuDays: the alert threshold (0 = 45 days, 1000+ = off).
func wuDays(s Settings) int {
	if s.WUDays <= 0 {
		return 45
	}
	return s.WUDays
}

var wuArgRe = regexp.MustCompile(`^at=\d{9,11};reboot=[01];warn=\d{1,3}$`)

var wuJobStates = map[string]string{
	"scheduled": "запланирована", "running": "устанавливаются", "rebooting": "перезагрузка", "done": "выполнено",
	"failed": "ошибка", "missed": "пропущено", "cancelled": "отменено",
}

// wuRebooting: the computer restarts after the updates ordered from
// Zentrix CSL — up to an hour after the planned restart (installing the
// updates during the restart takes long).
func wuRebooting(rec *AgentRec, now time.Time) bool {
	if rec.Report == nil || rec.Report.WinUpdate == nil || rec.Report.WinUpdate.Job == nil {
		return false
	}
	j := rec.Report.WinUpdate.Job
	return j.State == "rebooting" && now.Before(j.RebootAt.Add(time.Hour))
}

// wuSinceDays: days since the last installation (-1 — unknown).
func wuSinceDays(w *report.WinUpdate, now time.Time) int {
	if w == nil || w.LastInstall.IsZero() {
		return -1
	}
	return int(now.Sub(w.LastInstall).Hours() / 24)
}

// analyzeWULocked: the alerts and the journal of Windows Update.
func (a *App) analyzeWULocked(rec *AgentRec, s Settings, raise func(kind, sev, t, msg string), now time.Time) {
	w := rec.Report.WinUpdate
	if w == nil {
		return
	}
	if strings.Contains(strings.ToLower(rec.Report.OS), "linux") {
		return // Linux-агент 1.0.202 и старше прикладывал ошибку заглушки Windows Update (1.0.203: агент заглушку больше не запускает)
	}
	if days := wuSinceDays(w, now); w.Pending > 0 && days >= 0 && days >= wuDays(s) && wuDays(s) < 1000 {
		msg := fmt.Sprintf("Ожидают установки: %d", w.Pending)
		if w.Security > 0 {
			msg += fmt.Sprintf(" (обновлений безопасности: %d)", w.Security)
		}
		msg += ". Последняя установка: " + fmtTime(w.LastInstall)
		if w.LastTitle != "" {
			msg += " — " + trimRunes(w.LastTitle, 120)
		}
		msg += ". Установить: страница агента → «Обновления Windows» → «🌙 Установить ночью»."
		raise("wu", "warning", fmt.Sprintf("обновления Windows не устанавливались %s", pluralDays(days)), msg)
	}
	if w.Error != "" && (w.CheckedAt.IsZero() || now.Sub(w.CheckedAt) > 7*24*time.Hour) {
		raise("wuerr", "warning", "Центр обновления Windows не работает", "Проверка обновлений не удаётся: "+w.Error+
			". Пока это так, компьютер не получает исправлений безопасности. Проверьте службу «Центр обновления Windows» и доступ к серверам обновлений"+
			map[bool]string{true: " (WSUS " + w.WSUS + ")", false: ""}[w.WSUS != ""]+".")
	}
	j := w.Job
	if j == nil {
		return
	}
	if seen := j.ID + ":" + j.State; seen != rec.WUJobSeen {
		rec.WUJobSeen = seen
		switch j.State {
		case "scheduled":
			a.logLocked("info", rec.ClientID, a.agentTitle(rec)+": установка обновлений Windows запланирована на "+fmtTime(j.At), wuJobOpts(j))
		case "running":
			a.logLocked("info", rec.ClientID, a.agentTitle(rec)+": устанавливаются обновления Windows", wuJobOpts(j))
		case "rebooting", "done":
			a.logLocked("info", rec.ClientID, a.agentTitle(rec)+": обновления Windows — "+wuJobStates[j.State], j.Message)
		case "failed", "missed":
			a.logLocked("warning", rec.ClientID, a.agentTitle(rec)+": обновления Windows не установлены", j.Message)
		case "cancelled":
			a.logLocked("info", rec.ClientID, a.agentTitle(rec)+": установка обновлений Windows отменена", j.Message)
		}
	}
	if (j.State == "failed" || j.State == "missed") && now.Sub(j.Finished) < 24*time.Hour {
		raise("wujob:"+j.ID, "warning", "обновления Windows не установлены", j.Message+". Можно запланировать заново: страница агента → «Обновления Windows».")
	}
}

func wuJobOpts(j *report.WUJob) string {
	if !j.Reboot {
		return "Без автоматической перезагрузки."
	}
	return fmt.Sprintf("С перезагрузкой, если она нужна; пользователей предупредит за %d мин.", j.WarnMin)
}

// WUItemRow is a computer in «Обновления Windows».
type WUItemRow struct {
	AgentID   string            `json:"agentId"`
	Agent     string            `json:"agent"`
	ClientID  string            `json:"clientId"`
	Client    string            `json:"client"`
	OS        string            `json:"os,omitempty"`
	Online    bool              `json:"online"`
	Commands  bool              `json:"commands"` // remote commands allowed
	Reported  bool              `json:"reported"` // the agent reports Windows Update (1.0.48+)
	SinceDays int               `json:"sinceDays"`
	State     string            `json:"state"` // ok, warn, err, unknown
	Users     []string          `json:"users"`
	Maint     []string          `json:"maint"`               // maintenance windows of the client
	MaintNext int64             `json:"maintNext,omitempty"` // the start of the next window (unix)
	WU        *report.WinUpdate `json:"wu,omitempty"`
}

func (a *App) winUpdatesLocked(clientID string, now time.Time) []WUItemRow {
	s := a.data.Settings
	limit := time.Duration(s.AgentOfflineMin) * time.Minute
	out := []WUItemRow{}
	for _, rec := range a.agents {
		r := rec.Report
		if r == nil || rec.isVirtual() || clientID != "" && rec.ClientID != clientID || now.Sub(rec.LastSeen) > 30*24*time.Hour {
			continue
		}
		row := WUItemRow{AgentID: rec.ID, Agent: rec.Hostname, ClientID: rec.ClientID, Client: "не назначен", OS: strings.TrimSpace(strings.TrimPrefix(r.OS, "Microsoft ")),
			Online: now.Sub(rec.LastSeen) <= limit, Commands: r.CommandsEnabled, Reported: r.WinUpdate != nil, WU: r.WinUpdate, State: "unknown", SinceDays: wuSinceDays(r.WinUpdate, now)}
		row.Maint = []string{}
		if c := a.findClient(rec.ClientID); c != nil {
			row.Client = c.Name
			for _, mw := range c.Maintenance {
				row.Maint = append(row.Maint, describeWindow(mw))
			}
			if t := nextWindowStart(c.Maintenance, now); !t.IsZero() {
				row.MaintNext = t.Unix()
			}
		}
		row.Users = sessionUsers(r.Sessions, row.Online)
		if row.Users == nil {
			row.Users = []string{}
		}
		if w := r.WinUpdate; w != nil {
			switch {
			case w.Error != "" && (w.CheckedAt.IsZero() || now.Sub(w.CheckedAt) > 7*24*time.Hour):
				row.State = "err"
			case w.Pending > 0 && row.SinceDays >= wuDays(s):
				row.State = "err"
			case w.Security > 0 || w.Pending > 0 && row.SinceDays >= 30:
				row.State = "warn"
			case !w.CheckedAt.IsZero():
				row.State = "ok"
			}
		}
		out = append(out, row)
	}
	rank := map[string]int{"err": 3, "warn": 2, "unknown": 1, "ok": 0}
	sort.SliceStable(out, func(i, j int) bool {
		if rank[out[i].State] != rank[out[j].State] {
			return rank[out[i].State] > rank[out[j].State]
		}
		if out[i].Client != out[j].Client {
			return out[i].Client < out[j].Client
		}
		return strings.ToLower(out[i].Agent) < strings.ToLower(out[j].Agent)
	})
	return out
}

// GET /api/winupdates?client=
func (a *App) apiWinUpdates(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	a.mu.RLock()
	items := a.winUpdatesLocked(r.URL.Query().Get("client"), now)
	days := wuDays(a.data.Settings)
	a.mu.RUnlock()
	writeJSON(w, map[string]interface{}{"items": items, "warnDays": days})
}

// POST /api/winupdates/install {agents, at (unix), reboot, warn} — the night
// installation on several computers; action "scan" / "cancel" — check now /
// cancel the job.
func (a *App) apiWinUpdatesInstall(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Agents []string `json:"agents"`
		Action string   `json:"action"` // install (default), scan, cancel
		At     int64    `json:"at"`
		Reboot bool     `json:"reboot"`
		Warn   int      `json:"warn"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	action, arg := "wu-install", ""
	switch req.Action {
	case "", "install":
		now := time.Now()
		at := time.Unix(req.At, 0)
		if req.At == 0 || at.Before(now.Add(-5*time.Minute)) || at.After(now.Add(7*24*time.Hour)) {
			writeErr(w, 400, "время установки — от текущего момента до недели вперёд")
			return
		}
		if req.Warn < 0 || req.Warn > 120 {
			writeErr(w, 400, "предупреждение пользователей — от 0 до 120 минут")
			return
		}
		rb := 0
		if req.Reboot {
			rb = 1
		}
		arg = fmt.Sprintf("at=%d;reboot=%d;warn=%d", req.At, rb, req.Warn)
	case "scan":
		action = "wu-scan"
	case "cancel":
		action = "wu-cancel"
	default:
		writeErr(w, 400, "неизвестное действие")
		return
	}
	if len(req.Agents) == 0 || len(req.Agents) > 500 {
		writeErr(w, 400, "не выбраны компьютеры")
		return
	}
	queued, failed := []string{}, []string{}
	a.mu.Lock()
	for _, id := range req.Agents {
		rec := a.agents[id]
		name := id
		if rec != nil {
			name = rec.Hostname
		}
		if _, err := a.queueCommandLocked(id, action, arg); err != nil {
			failed = append(failed, name+": "+err.Error())
			continue
		}
		queued = append(queued, name)
	}
	interval := a.data.Settings.AgentInterval
	a.mu.Unlock()
	a.requestAgentSave()
	writeJSON(w, map[string]interface{}{"queued": queued, "failed": failed, "waitSec": interval})
}

// nextWindowStart: the nearest start of a maintenance window within a week
// (zero — none).
func nextWindowStart(ws []MaintWindow, now time.Time) time.Time {
	var best time.Time
	y, m, d := now.Date()
	for i := 0; i <= 7; i++ {
		day := time.Date(y, m, d+i, 0, 0, 0, 0, now.Location())
		for _, w := range ws {
			from, ok := parseHM(w.From)
			if !ok || !dayIn(w.Days, isoDay(day)) {
				continue
			}
			t := day.Add(time.Duration(from) * time.Minute)
			if t.After(now) && (best.IsZero() || t.Before(best)) {
				best = t
			}
		}
	}
	return best
}

// wuCheckArg validates the command arguments (queueLocked).
func wuCheckArg(rec *AgentRec, action, arg string) error {
	if rec.Report != nil && rec.Report.WinUpdate == nil {
		return fmt.Errorf("агент ещё не сообщал о Центре обновления Windows (нужен агент 1.0.48+, первая проверка — через 3 минуты после запуска службы)")
	}
	if action == "wu-install" {
		if !wuArgRe.MatchString(arg) {
			return fmt.Errorf("неверные параметры установки обновлений")
		}
		if n, _ := strconv.Atoi(arg[strings.LastIndex(arg, "=")+1:]); n > 120 {
			return fmt.Errorf("предупреждение пользователей — от 0 до 120 минут")
		}
	} else if arg != "" {
		return fmt.Errorf("у команды нет параметров")
	}
	return nil
}
