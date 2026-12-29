package agent

import (
	"strings"
	"testing"
)

// Скрипт тяжёлого сбора лёгкой сборки (с длинным списком отслеживаемых
// служб) помещается в командную строку powershell.exe (psPlainArgs).
func TestPsPlainHeavyFits(t *testing.T) {
	names := make([]string, 60)
	for i := range names {
		names[i] = "Служба резервного копирования " + strings.Repeat("x", 20)
	}
	if _, err := psPlainArgs(`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, psWatchPrefix(names)+heavyScript()); err != nil {
		t.Fatal(err)
	}
}
