//go:build !windows

package agent

import "errors"

// The behaviour checks read Windows data; on other systems (development,
// tests) there is nothing to collect.
func collectThreatOS(sinceMin int) *threatRaw { return nil }

func collectScriptsOS(sinceMin int) *threatRaw { return nil }

func enableProcAudit() error { return errors.New("только Windows") }
