package hw

// Журнал оборудования BMC (1.0.273): iDRAC SEL, iLO IML, журнал событий
// Supermicro — Redfish LogServices → Entries (LogEntry: Created, Severity,
// Message, SensorType, MessageId; iLO — Oem.Hpe.Repaired). В журнал попадают
// и кратковременные сбои, которых уже не видно по датчикам: вентилятор
// провалился ниже порога и восстановился, блок питания терял вход, модуль
// памяти превысил порог исправленных ошибок.
//
// Журнал бывает большим (до тысячи записей), поэтому он читается не чаще
// раза в 30 минут на один BMC (кэш в памяти процесса, который опрашивает
// оборудование), в отчёт идут только «Warning» и «Critical» за 7 дней,
// не больше 30 новых. Журнал входов iLO (IEL) и журнал Lifecycle iDRAC не
// читаются — там в основном входы пользователей и изменения настроек.

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

const (
	selEvery    = 30 * time.Minute
	selKeep     = 7 * 24 * time.Hour
	selMax      = 30
	selPages    = 10
	selSingleMx = 40 // записи-ссылки (без раскрытия) — читаем не больше стольких последних
)

type selCached struct {
	at time.Time
	ev []report.HWEvent
	ok bool
}

var selCache = struct {
	sync.Mutex
	m map[string]selCached
}{m: map[string]selCached{}}

// events fills hw.Events from the BMC event logs (cached for selEvery).
func (r *redfish) events(ctx context.Context, hw *report.Hardware, root rfObj, systems []rfObj) {
	now := time.Now()
	selCache.Lock()
	c, have := selCache.m[r.base]
	selCache.Unlock()
	if have && now.Sub(c.at) < selEvery {
		hw.Events, hw.EventsRead = c.ev, c.ok
		return
	}
	var services []rfObj
	for _, sys := range systems {
		if lp := sys.link("LogServices"); lp != "" {
			if l, err := r.members(ctx, lp); err == nil {
				services = append(services, l...)
			}
		}
	}
	if mp := root.link("Managers"); mp != "" {
		if mgrs, err := r.members(ctx, mp); err == nil {
			for _, m := range mgrs {
				if lp := m.link("LogServices"); lp != "" {
					if l, err := r.members(ctx, lp); err == nil {
						services = append(services, l...)
					}
				}
			}
		}
	}
	seen := map[string]bool{}
	var out []report.HWEvent
	read := false
	for _, s := range services {
		id := strings.ToLower(s.str("Id"))
		if id != "sel" && id != "iml" && !strings.EqualFold(s.str("LogEntryType"), "SEL") {
			continue
		}
		ep := s.link("Entries")
		if ep == "" || seen[ep] {
			continue
		}
		seen[ep] = true
		ev, ok := r.logEntries(ctx, ep, firstNonEmpty(s.str("Id"), s.str("Name")), now)
		if ok {
			read = true
			out = append(out, ev...)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	if len(out) > selMax {
		out = out[:selMax]
	}
	hw.Events, hw.EventsRead = out, read
	selCache.Lock()
	selCache.m[r.base] = selCached{at: now, ev: out, ok: read}
	selCache.Unlock()
}

// logEntries reads one Entries collection (with pages); returns the
// warnings and failures of the last selKeep.
func (r *redfish) logEntries(ctx context.Context, path, log string, now time.Time) ([]report.HWEvent, bool) {
	var entries, links []rfObj
	next, pages, ok := path, 0, false
	for next != "" && pages < selPages {
		col, err := r.get(ctx, next)
		if err != nil {
			break
		}
		ok = true
		pages++
		for _, m := range col.list("Members") {
			if len(m) > 2 {
				entries = append(entries, m)
			} else if m.str("@odata.id") != "" {
				links = append(links, m)
			}
		}
		next = col.str("Members@odata.nextLink")
	}
	// записи-ссылки: сначала просим раскрыть ($expand), иначе читаем последние
	if len(entries) == 0 && len(links) > 0 {
		if col, err := r.get(ctx, path+"?$expand=."); err == nil {
			for _, m := range col.list("Members") {
				if len(m) > 2 {
					entries = append(entries, m)
				}
			}
		}
		if len(entries) == 0 {
			if len(links) > selSingleMx {
				links = links[len(links)-selSingleMx:]
			}
			for _, l := range links {
				if e, err := r.get(ctx, l.str("@odata.id")); err == nil {
					entries = append(entries, e)
				}
			}
		}
	}
	var out []report.HWEvent
	for _, e := range entries {
		ev, good := selEvent(e, log, now)
		if good {
			out = append(out, ev)
		}
	}
	return out, ok
}

// selEvent: a LogEntry worth reporting (Warning / Critical, not repaired,
// not older than selKeep).
func selEvent(e rfObj, log string, now time.Time) (report.HWEvent, bool) {
	sev := strings.ToLower(e.str("Severity"))
	if sev != "warning" && sev != "critical" {
		return report.HWEvent{}, false
	}
	if e.str("Oem", "Hpe", "Repaired") == "true" || e.str("Oem", "Hp", "Repaired") == "true" {
		return report.HWEvent{}, false
	}
	t, err := time.Parse(time.RFC3339, e.str("Created"))
	if err != nil || now.Sub(t) > selKeep || t.After(now.Add(24*time.Hour)) {
		return report.HWEvent{}, false
	}
	msg := strings.Join(strings.Fields(e.str("Message")), " ")
	if msg == "" {
		msg = e.str("Name")
	}
	if r := []rune(msg); len(r) > 300 {
		msg = string(r[:300]) + "…"
	}
	return report.HWEvent{ID: e.str("Id"), Time: t, Severity: sev, Message: msg,
		Sensor: firstNonEmpty(e.str("SensorType"), e.str("MessageId")), Log: log}, true
}
