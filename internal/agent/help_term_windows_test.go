//go:build windows

package agent

import (
	"strings"
	"testing"
)

// Exercise the actual cmd/pipe path with explicit OEM Cyrillic output, rather
// than relying on the CI machine's locale or its installed network adapters.
func TestRunHelpCmdDecodesOEMOutput(t *testing.T) {
	command := `powershell.exe -NoLogo -NoProfile -Command "[Console]::OutputEncoding=[System.Text.Encoding]::GetEncoding(866);[Console]::Write('Настройка протокола IP для Windows')"`
	out, done := runHelpCmd(command)
	if !done || strings.TrimSpace(out) != "Настройка протокола IP для Windows" {
		t.Fatalf("output=%q, done=%v", out, done)
	}
}
