//go:build !windows

package agent

import "github.com/zigorminsk-debug/dashboard-client/internal/report"

func openRelayFirewall(port int) string { return "" }

// relayNetProfiles: Windows only (relay_windows.go); a variable for the tests.
var relayNetProfiles = func() []report.NetProfile { return nil }

func closeRelayFirewall() {}

const relayRule = "Zentrix CSL Agent - главный агент"
