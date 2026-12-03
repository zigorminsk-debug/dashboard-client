package admin

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/updater"
)

func TestAgentLatest(t *testing.T) {
	a := &App{}
	if updater.IsDev() {
		// a development build does not announce its own version
		if v := a.agentLatestLocked(); v != "" {
			t.Fatalf("dev build: %q", v)
		}
	}
	a.update.Latest = "9.9.9"
	if v := a.agentLatestLocked(); v != "9.9.9" {
		t.Fatalf("a newer published release: %q", v)
	}
	a.update.Latest = "0.0.1"
	if v := a.agentLatestLocked(); !updater.IsDev() && v == "0.0.1" {
		t.Fatalf("an older release must not be announced: %q", v)
	}
	b, _ := json.Marshal(report.Reply{OK: true, AgentLatest: "1.0.37"})
	if !strings.Contains(string(b), `"agentLatest":"1.0.37"`) {
		t.Fatal(string(b))
	}
	b, _ = json.Marshal(report.Reply{OK: true})
	if strings.Contains(string(b), "agentLatest") {
		t.Fatal("omitempty")
	}
}
