//go:build windows

package agent

import (
	"strings"
	"testing"
)

// 1.0.174: av-команды должны честно сообщать результат. Раньше «включить
// защиту» писало зелёное «выполнено», когда Set-MpPreference проходил, а
// реальное время оставалось выключенным (политика, Tamper Protection, другой
// антивирус); «быстрая проверка» сообщала «запущена», даже когда MpCmdRun
// умирал сразу. Теперь оба случая — команда с ошибкой и причиной.
func TestAvCommandsVerify(t *testing.T) {
	if !strings.Contains(avOnPS, "if (-not $st.RealTimeProtectionEnabled)") {
		t.Fatal("avOnPS: нет проверки реального времени после включения")
	}
	if strings.Count(avOnPS, "exit 1") < 2 {
		t.Fatal("avOnPS: ошибка включения не должна завершаться успешно")
	}
	if !strings.Contains(avOffPS, "if ($st.RealTimeProtectionEnabled)") {
		t.Fatal("avOffPS: нет проверки после выключения")
	}
	if !strings.Contains(avScanPS, "WaitForExit(8000)") || !strings.Contains(avScanPS, "ExitCode -ne 0") {
		t.Fatal("avScanPS: нет проверки запуска скана")
	}
}
