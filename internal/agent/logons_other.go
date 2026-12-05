//go:build !windows

package agent

// История входов — только Windows (см. logons_windows.go).

import (
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func collectLogonsOS(since time.Time) ([]report.LogonEvent, error) { return nil, nil }
