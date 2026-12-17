package admin

// История входов (1.0.48, пункт 4 плана): приём данных агентов
// (report.LogonEvent — журнал Security 4624, консоль и RDP; с 1.0.177 также
// выключения и перезагрузки сервера — журнал System 1074/6008), слияние по
// ключу без дублей и подача в интерфейс: карточка «История входов и
// перезагрузок» на странице агента и поиск Ctrl+K по пользователям из истории
// (agentSummary.LogonUsers, summarizeAgent). Логика слияния — как на агенте
// (internal/agent/logons.go), но своя: пакет admin не зависит от agent.

import (
	"sort"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

const (
	logonsMax  = 2000                // entries kept per agent
	logonsKeep = 90 * 24 * time.Hour // the history window
)

// mergeLogonsLocked merges the logon history of the report into the record
// (the caller holds a.mu for writing).
func (a *App) mergeLogonsLocked(rec *AgentRec, r *report.Report, now time.Time) {
	if len(r.Logons) == 0 {
		return
	}
	rec.Logons = mergeLogons(rec.Logons, r.Logons, logonsMax, logonsKeep, now)
	r.Logons = nil // kept in rec.Logons, not in every stored report
}

// logonUsers returns the distinct users of the last two weeks (newest first,
// max 12) — for the Ctrl+K search. Power events (reboot/off/emergency) are
// not users — skipped.
func logonUsers(list []report.LogonEvent, now time.Time) []string {
	since := now.AddDate(0, 0, -14)
	seen := map[string]bool{}
	var out []string
	for i := len(list) - 1; i >= 0 && len(out) < 12; i-- {
		e := list[i]
		if e.T.Before(since) {
			break // sorted by time: the older ones are over
		}
		if e.Kind != "console" && e.Kind != "rdp" {
			continue
		}
		u := strings.ToLower(e.User)
		if u == "" || seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, e.User)
	}
	return out
}

// mergeLogons merges src into dst by the key: no duplicates, bounded by max
// entries and keep days (the newest stay), sorted by time.
func mergeLogons(dst, src []report.LogonEvent, max int, keep time.Duration, now time.Time) []report.LogonEvent {
	seen := map[string]bool{}
	out := make([]report.LogonEvent, 0, len(dst)+len(src))
	for _, e := range append(append([]report.LogonEvent{}, dst...), src...) {
		if e.Key == "" || seen[e.Key] {
			continue
		}
		if !e.T.IsZero() && now.Sub(e.T) > keep {
			continue
		}
		seen[e.Key] = true
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].T.Before(out[j].T) })
	if len(out) > max {
		out = out[len(out)-max:]
	}
	return out
}
