package admin

import (
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// The actions made in the local console of a main agent go to the journal
// once each, even when the agent sends them again.
func TestConsoleEventsJournal(t *testing.T) {
	a := newTestApp(t)
	rec := &AgentRec{ID: "ag1", Hostname: "SRV-HV01"}
	now := time.Now()
	evs := []report.ConsoleEvent{
		{ID: "00000000000000a1", At: now, User: "CORP\\admin", Text: "служба агента перезапущена"},
		{ID: "00000000000000a2", At: now, Text: "команда агенту 192.168.1.5: обновить данные"},
		{ID: "00000000000000a3", At: now, Text: ""},
	}
	count := func() (n int, last LogEvent) {
		for _, e := range a.events {
			if strings.HasPrefix(e.Title, "Локальная консоль") {
				n++
				last = e
			}
		}
		return
	}
	a.mu.Lock()
	a.consoleEventsLocked(rec, evs, now)
	a.consoleEventsLocked(rec, evs, now) // the reply was lost: sent again
	a.mu.Unlock()
	n, last := count()
	if n != 2 || !strings.Contains(last.Title, "SRV-HV01") || !strings.Contains(last.Message, "обновить данные") {
		t.Fatalf("journal: %d %+v", n, last)
	}
	for _, e := range a.events {
		if strings.Contains(e.Message, "перезапущена") && !strings.Contains(e.Title, "CORP\\admin") {
			t.Fatalf("no user: %+v", e)
		}
	}
}
