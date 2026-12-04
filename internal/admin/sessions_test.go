package admin

import (
	"testing"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func TestSessionUsers(t *testing.T) {
	ss := []report.UserSession{{User: "CORP\\petrov", State: "disconnected"}, {User: "CORP\\ivanov", State: "active"}}
	got := sessionUsers(ss, true)
	if len(got) != 2 || got[0] != "CORP\\ivanov" || got[1] != "CORP\\petrov (отключён)" {
		t.Fatalf("%v", got)
	}
	if sessionUsers(ss, false) != nil || sessionUsers(nil, true) != nil {
		t.Fatal("offline / nobody")
	}
}
