//go:build !windows

package agent

import "github.com/zigorminsk-debug/dashboard-client/internal/report"

// Hyper-V exists on Windows only.
func collectHyperV() *report.HyperV { return nil }
