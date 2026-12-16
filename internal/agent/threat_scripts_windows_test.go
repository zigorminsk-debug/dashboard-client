//go:build windows

package agent

import (
	"strings"
	"testing"
)

// 41/2: блок инвентаря планировщика — ПЕРВЫМ в psScripts (раньше стоял после
// тяжёлых запросов событий и таймаут 50с добивал его последним), завершается
// маркером TINVK либо TINF с текстом ошибки, есть фолбэк COM Schedule.Service
// для систем без cmdlet Get-ScheduledTask.
func TestPsScriptsTasksFirst(t *testing.T) {
	iInv := strings.Index(psScripts, "$invOk = $false")
	iEvt := strings.Index(psScripts, "Get-WinEvent")
	iK := strings.Index(psScripts, "O 'TINVK'")
	iF := strings.Index(psScripts, "O 'TINF'")
	iCom := strings.Index(psScripts, "Schedule.Service")
	if iInv < 0 || iEvt < 0 || iK < 0 || iF < 0 || iCom < 0 {
		t.Fatalf("markers: inv=%d evt=%d TINVK=%d TINF=%d com=%d", iInv, iEvt, iK, iF, iCom)
	}
	if iInv >= iEvt || iK >= iEvt || iF >= iEvt {
		t.Fatalf("блок инвентаря должен стоять до запросов событий: inv=%d evt=%d", iInv, iEvt)
	}
	// старый блок в конце psScripts удалён — маркеры ровно по одному
	if strings.Count(psScripts, "O 'TINVK'") != 1 || strings.Count(psScripts, "O 'TINF'") != 1 || strings.Count(psScripts, "O 'TASK'") != 1 {
		t.Fatal("дубли маркеров — старый блок не удалён")
	}
	if strings.Contains(psScripts, "1.0.129/1.0.132: задания планировщика") {
		t.Fatal("старый блок инвентаря остался в конце")
	}
}
