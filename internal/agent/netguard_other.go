//go:build !windows

package agent

// Контроль локальной сети: чтение журнала и опрос общих папок — только
// Windows (netguard_windows.go); журнал и отчёты работают везде.
func ngPlatform(m *ngMonitor) {}
