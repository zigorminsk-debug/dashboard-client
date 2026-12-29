package agent

// История входов (1.0.48, пункт 4 плана): кто, когда, консоль или RDP.
//
// Каждые 15 минут агент читает журнал Security — события 4624 с типами входа
// 2 (консоль) и 10 (RDP) с момента последнего чтения, машинные учётки,
// ANONYMOUS, DWM/UMFD и служебные записи отбрасываются. Найденное хранится в
// %ProgramData%\NetMonitorAgent\logons.json — кольцо на 2000 записей за 90
// дней, непереданное — отдельным списком; он уходит с отчётами и очищается,
// когда сервер принял отчёт (как события консоли, console_bridge.go).
// На сервере записи сливаются по ключу (время+пользователь+тип+адрес), так
// что повторная отправка после сбоя не создаёт дублей.
//
// Логика без платформенных вызовов — здесь; PowerShell — logons_windows.go.

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

const (
	logonsMax       = 2000 // the ring size and the merge bound (server side too)
	logonsKeep      = 90 * 24 * time.Hour
	logonsEvery     = 15 * time.Minute   // the journal is read this often
	logonsFirst     = 25 * time.Second   // the first read after the start
	logonsBackfill  = 7 * 24 * time.Hour // the first read covers a week back
	logonsPSLineMax = 4000
)

// LogonMonitor keeps the ring and the not-yet-delivered events.
type LogonMonitor struct {
	mu      sync.Mutex
	path    string
	since   time.Time           // the journal is read from this moment
	ring    []report.LogonEvent // everything kept (the history)
	unsent  []report.LogonEvent // not yet accepted by Zentrix CSL
	now     func() time.Time
	collect func(since time.Time) ([]report.LogonEvent, error) // nil: not Windows
}

func newLogonMonitor(dir string) *LogonMonitor {
	m := &LogonMonitor{path: filepath.Join(dir, "logons.json"), now: time.Now}
	m.load()
	return m
}

func (m *LogonMonitor) load() {
	b, err := os.ReadFile(m.path)
	if err != nil {
		return
	}
	var st struct {
		Since  time.Time           `json:"since"`
		Unsent []report.LogonEvent `json:"unsent"`
		Ring   []report.LogonEvent `json:"ring"`
	}
	if json.Unmarshal(b, &st) != nil {
		return
	}
	m.since, m.unsent, m.ring = st.Since, st.Unsent, st.Ring
}

func (m *LogonMonitor) saveLocked() {
	st := struct {
		Since  time.Time           `json:"since"`
		Unsent []report.LogonEvent `json:"unsent"`
		Ring   []report.LogonEvent `json:"ring"`
	}{m.since, m.unsent, m.ring}
	if b, err := json.Marshal(&st); err == nil {
		if err := os.WriteFile(m.path, b, 0o600); err != nil {
			log.Printf("История входов: не удалось сохранить %s: %v", m.path, err)
		}
	}
}

// Loop reads the Security log every logonsEvery (like the program inventory,
// software.go).
func (m *LogonMonitor) Loop(stop <-chan struct{}) {
	next := m.now().Add(logonsFirst)
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		if !m.now().Before(next) {
			m.scan()
			next = m.now().Add(logonsEvery)
		}
	}
}

func (m *LogonMonitor) scan() {
	if m.collect == nil {
		return
	}
	m.mu.Lock()
	since := m.since
	if since.IsZero() {
		since = m.now().Add(-logonsBackfill) // the first read: a week back
	}
	m.mu.Unlock()
	evs, err := m.collect(since)
	if err != nil {
		log.Printf("История входов: не удалось прочитать журнал: %v", err)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(evs) == 0 {
		m.since = m.now().Add(-time.Minute) // a little overlap, the keys are unique
		m.saveLocked()
		return
	}
	// new events first: to the unsent list and to the ring
	old := map[string]bool{}
	for _, e := range m.ring {
		old[e.Key] = true
	}
	added := 0
	for _, e := range evs {
		if e.Key == "" || old[e.Key] {
			continue
		}
		old[e.Key] = true
		m.unsent = append(m.unsent, e)
		added++
	}
	m.since = m.now().Add(-time.Minute)
	// bounds: the newest stay
	m.ring = mergeLogons(m.ring, evs, logonsMax, logonsKeep, m.now())
	if len(m.unsent) > logonsMax {
		m.unsent = append([]report.LogonEvent{}, m.unsent[len(m.unsent)-logonsMax:]...)
	}
	m.saveLocked()
	if added > 0 {
		log.Printf("История входов: +%d входов (всего %d, ждут отправки %d)", added, len(m.ring), len(m.unsent))
	}
}

// attach puts the not-yet-delivered events into the report.
func (m *LogonMonitor) attach(rep *report.Report) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.unsent) == 0 {
		return
	}
	rep.Logons = append([]report.LogonEvent{}, m.unsent...)
}

// sent: the server accepted the report — the unsent list is cleared (the
// server keeps the history, duplicates would be merged by the key).
func (m *LogonMonitor) sent() {
	m.mu.Lock()
	m.unsent = nil
	m.saveLocked()
	m.mu.Unlock()
}

// before is the latest logon at or before t — «кто был залогинен, когда
// остановили службы» for threat.go (the ring is kept sorted by mergeLogons).
// Power events (reboot/off/emergency, 1.0.177) are not «кто был залогинен» —
// they are skipped.
func (m *LogonMonitor) before(t time.Time) (report.LogonEvent, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.ring) - 1; i >= 0; i-- {
		e := m.ring[i]
		if e.Kind != "console" && e.Kind != "rdp" {
			continue
		}
		if !e.T.After(t) {
			return e, true
		}
	}
	return report.LogonEvent{}, false
}

// history: копия истории входов (знаком ли адрес — inquiry.go).
func (m *LogonMonitor) history() []report.LogonEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]report.LogonEvent(nil), m.ring...)
}

// logonsKey is the identity of an event for the dedup on both sides.
func logonsKey(t time.Time, user, kind, ip string) string {
	return t.UTC().Format(time.RFC3339) + "|" + user + "|" + kind + "|" + ip
}

// mergeLogons merges src into dst by the key: no duplicates, bounded by max
// entries and keep days (the newest stay). The result is sorted by time.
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

// parseLogonsOutput reads the script output (TAG\tk=v… lines) and builds the
// events. Only the LOGON lines are kept; the user is limited, the keys are
// built from the event time.
func parseLogonsOutput(out string) []report.LogonEvent {
	var evs []report.LogonEvent
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		if len(line) > logonsPSLineMax {
			line = line[:logonsPSLineMax]
		}
		tag, kv := splitPSLine(line)
		if tag != "LOGON" {
			continue
		}
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(kv["t"]))
		if err != nil || t.IsZero() {
			continue
		}
		tp := strings.TrimSpace(kv["type"])
		// power events of the System journal (1.0.177): reboot/off (1074 —
		// the initiator in user, details in text) and emergency (6008). The
		// logon filters below do not apply to them: the initiator is often
		// NT AUTHORITY\SYSTEM, and there is no IP at all.
		if tp == "reboot" || tp == "off" || tp == "emergency" {
			user := strings.TrimSpace(kv["user"])
			if strings.HasPrefix(user, "NT AUTHORITY\\") || strings.HasPrefix(user, "NT SERVICE\\") || strings.HasSuffix(user, "$") {
				user = "система" // the script already maps these, a defensive repeat
			}
			e := report.LogonEvent{Key: logonsKey(t, user, tp, ""), T: t.UTC(), User: user, Kind: tp, Text: strings.TrimSpace(kv["text"])}
			if seen[e.Key] {
				continue
			}
			seen[e.Key] = true
			evs = append(evs, e)
			continue
		}
		kind := "console"
		if tp == "10" {
			kind = "rdp"
		}
		user := strings.TrimSpace(kv["user"])
		ip := strings.TrimSpace(kv["ip"])
		// the same exclusions as the script — a defensive filter: the list
		// must not carry machine accounts and service names
		if user == "" || user == "ANONYMOUS LOGON" || strings.HasSuffix(user, "$") ||
			strings.HasPrefix(user, "DWM-") || strings.HasPrefix(user, "UMFD-") ||
			strings.HasPrefix(user, "NT AUTHORITY\\") || strings.HasPrefix(user, "NT SERVICE\\") ||
			strings.HasPrefix(user, "Window Manager\\") {
			continue
		}
		e := report.LogonEvent{Key: logonsKey(t, user, kind, ip), T: t.UTC(), User: user, Kind: kind, IP: ip}
		if seen[e.Key] {
			continue
		}
		seen[e.Key] = true
		evs = append(evs, e)
	}
	sort.Slice(evs, func(i, j int) bool { return evs[i].T.Before(evs[j].T) })
	return evs
}

// logonEventText is a tiny helper for the log line.
func logonEventText(e report.LogonEvent) string {
	return fmt.Sprintf("%s %s %s %s", e.T.Local().Format("02.01 15:04"), e.User, e.Kind, e.IP)
}
