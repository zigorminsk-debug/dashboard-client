//go:build !windows

package agent

import "github.com/zigorminsk-debug/dashboard-client/internal/report"

// Security data is collected on Windows only; on other systems the bait
// files work (for development and tests), the OS part reports nothing.
func collectSecurityOS() (*report.SecReport, []string) { return nil, nil }

func hideFile(string) {}

func extraCanaryDirs() []string { return nil }
