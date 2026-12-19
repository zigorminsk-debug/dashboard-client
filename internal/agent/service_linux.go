//go:build linux

package agent

// Служба systemd (1.0.192): unit-файл + enable --now (см. main.go «install»).

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
)

func systemdRun(args ...string) error {
	return exec.Command("systemctl", args...).Run()
}

// InstallServiceLinux: unit-файл и запуск службы.
func InstallServiceLinux(binPath string) error {
	const unit = `/etc/systemd/system/netmonitor-agent.service`
	body := `[Unit]
Description=Zentrix CSL Agent — мониторинг сервера (Linux)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=` + strconv.Quote(binPath) + ` run
Restart=always
RestartSec=15
Nice=5

[Install]
WantedBy=multi-user.target
`
	if err := os.WriteFile(unit, []byte(body), 0o644); err != nil {
		return err
	}
	if err := systemdRun("daemon-reload"); err != nil {
		return err
	}
	if err := systemdRun("enable", "--now", "netmonitor-agent.service"); err != nil {
		return err
	}
	return nil
}

func RemoveServiceLinux() error {
	systemdRun("disable", "--now", "netmonitor-agent.service")
	os.Remove("/etc/systemd/system/netmonitor-agent.service")
	return systemdRun("daemon-reload")
}

// ServiceRunningLinux: служба сейчас активна (для «config» — нужен ли рестарт).
func ServiceRunningLinux() bool {
	out, err := exec.Command("systemctl", "is-active", "--quiet", "netmonitor-agent.service").Output()
	return err == nil || strings.TrimSpace(string(out)) == "active"
}

// ServiceStateLinux для «status»: активна / остановлена / сбой.
func ServiceStateLinux() string {
	out, err := exec.Command("systemctl", "is-active", "netmonitor-agent.service").Output()
	st := strings.TrimSpace(string(out))
	if err != nil && st == "" {
		return "не установлен (systemd недоступен)"
	}
	switch st {
	case "active":
		return "Запущена"
	case "inactive":
		return "Остановлена"
	case "failed":
		return "Сбой — журнал: journalctl -u netmonitor-agent"
	}
	return st
}
