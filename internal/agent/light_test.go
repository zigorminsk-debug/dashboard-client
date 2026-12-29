//go:build light

package agent

import (
	"strings"
	"testing"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Лёгкая сборка (1.0.293, light_on.go): запуск в CI —
// go test -tags light -run Light ./internal/agent/

func TestLightBuild(t *testing.T) {
	if !Light {
		t.Fatal("тег light не включил лёгкую сборку")
	}
}

// удалённая установка агентов: у установщика нет ни операций Windows
// (ADMIN$ + WMI), ни загрузки установщика
func TestLightInstallerEmpty(t *testing.T) {
	in := newInstaller()
	if in.ops != nil || in.setup != nil || in.localIP != nil {
		t.Fatal("в лёгкой сборке установщик агентов должен быть пустым")
	}
	var rep report.Report
	in.attach(&rep)
	if len(rep.Installs) != 0 {
		t.Fatalf("установок быть не может: %+v", rep.Installs)
	}
}

// обновления Windows: только проверка — установка, перезагрузка и отмена
// отвечают отказом
func TestLightWindowsUpdateHooks(t *testing.T) {
	if _, err := wuInstallHook()(); err != errWULight {
		t.Fatalf("установка обновлений: %v", err)
	}
	if _, err := wuRebootHook()(5, "x"); err != errWULight {
		t.Fatalf("перезагрузка: %v", err)
	}
	if _, err := wuAbortHook()(); err != errWULight {
		t.Fatalf("отмена: %v", err)
	}
}

func TestLightNoCommandsText(t *testing.T) {
	if !strings.Contains(LightNoCommands, "Лёгкая версия") || !strings.Contains(LightNoCommands, "ZentrixCSL-Agent-Light-Setup") {
		t.Fatal(LightNoCommands)
	}
}
