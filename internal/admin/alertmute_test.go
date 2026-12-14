package admin

import (
	"bytes"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestAlertMute — 🚫 «Не показывать»: тревога с тем же клиентом и заголовком
// больше не поднимается, уже активная гаснет; чужой заголовок работает как раньше.
func TestAlertMute(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.raiseLocked(alertSpec{Key: "k1", Severity: "warning", Title: "антивирус обнаружил угрозу", Message: "m1", OneShot: true})
	active := 0
	for _, al := range a.alerts {
		if al.Active {
			active++
		}
	}
	a.mu.Unlock()
	if active != 1 {
		t.Fatalf("до mute активных: %d", active)
	}

	// mute через роутер (без auth — guiHandler в тесте не вызывается)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/mute", bytes.NewBufferString(`{"id":"k1","title":"антивирус обнаружил угрозу","clientId":""}`))
	r.Header.Set("X-NetMonitor", "1")
	a.apiRouter(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"hidden":1`) {
		t.Fatalf("mute: %d %s", w.Code, w.Body.String())
	}

	// та же тревога больше не поднимается
	a.mu.Lock()
	a.raiseLocked(alertSpec{Key: "k2", Severity: "warning", Title: "антивирус обнаружил угрозу", Message: "m2", OneShot: true})
	// другой заголовок — поднимается
	a.raiseLocked(alertSpec{Key: "k3", Severity: "warning", Title: "Zabbix-агент не отвечает", Message: "m3", OneShot: true})
	active = 0
	for _, al := range a.alerts {
		if al.Active {
			active++
		}
	}
	muted := a.data.Settings.AlertMuted
	a.mu.Unlock()
	if active != 1 {
		t.Fatalf("после mute активных: %d (ждали 1 — только чужой заголовок)", active)
	}
	if len(muted) != 1 {
		t.Fatalf("AlertMuted: %#v", muted)
	}
}

// TestPsDiagAttach — вывод psdiag дописывает расположение скрипта в тревогу.
func TestPsDiagAttach(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.raiseLocked(alertSpec{Key: "avthreat:t1", Severity: "critical", Title: "антивирус обнаружил критическую угрозу",
		Message: "Антивирус обнаружил угрозы: Trojan:PowerShell/X amsi:\\Device\\HarddiskVolume4\\Windows\\System32\\WindowsPowerShell\\V1.0\\powershell.exe.", OneShot: true})
	a.psDiag = map[string]string{"cmd1": "avthreat:t1"}
	a.psDiagDoneLocked("cmd1", "текст блока\nC:\\Temp\\upd.ps1\n", true)
	var msg string
	for _, al := range a.alerts {
		if al.Key == "avthreat:t1" {
			msg = al.Message
		}
	}
	a.mu.Unlock()
	if !strings.Contains(msg, "🔍 Расположение скрипта: C:\\Temp\\upd.ps1") {
		t.Fatalf("сообщение без расположения: %q", msg)
	}
}

// TestAvDiagQueue — на avthreat уходит avdiag (разбор угрозы): один раз на
// ключ, а со вторым ключом — снова, даже когда путь к файлу уже известен.
func TestAvDiagQueue(t *testing.T) {
	a := newTestApp(t)
	a.agents["ag1"] = &AgentRec{ID: "ag1", Hostname: "pc1"}
	a.mu.Lock()
	a.avDiagQueueLocked("ag1", "av:1")
	if len(a.psDiag) != 1 {
		a.mu.Unlock()
		t.Fatalf("psDiag: %#v", a.psDiag)
	}
	a.avDiagQueueLocked("ag1", "av:1") // тот же ключ — не дублируем
	if len(a.psDiag) != 1 {
		a.mu.Unlock()
		t.Fatalf("повтор того же ключа не должен дублировать: %#v", a.psDiag)
	}
	a.avDiagQueueLocked("ag1", "av:2") // статус нужен и когда путь уже в событии
	if len(a.psDiag) != 2 {
		a.mu.Unlock()
		t.Fatalf("второй ключ должен попасть в очередь: %#v", a.psDiag)
	}
	a.mu.Unlock()
	_ = time.Now
}

// TestAvDiagAttach — вывод avdiag дописывает блок разбора (статус лечения,
// процесс, скрипт) в тревогу; повторный разбор заменяет предыдущий блок.
func TestAvDiagAttach(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.raiseLocked(alertSpec{Key: "avthreat:t1", Severity: "critical", Title: "антивирус обнаружил критическую угрозу",
		Message: "Антивирус обнаружил угрозы: Trojan:PowerShell/X amsi:\\Device\\x\\powershell.exe. Проверьте, удалена ли угроза, и откуда она появилась.", OneShot: true})
	a.psDiag = map[string]string{"cmd1": "avthreat:t1"}
	a.avDiagDoneLocked("cmd1",
		"13.12 14:05 · Trojan:PowerShell/X · процесс: powershell.exe · ресурс: amsi:\\Device\\x · статус: в карантине · вылечена: да · выполнялась: нет\n"+
			"Расположение скрипта: C:\\Temp\\upd.ps1", true)
	a.psDiag["cmd2"] = "avthreat:t1"
	a.avDiagDoneLocked("cmd2",
		"13.12 15:00 · Trojan:PowerShell/X · процесс: powershell.exe · статус: удалена · вылечена: да · выполнялась: нет", true)
	var msg string
	for _, al := range a.alerts {
		if al.Key == "avthreat:t1" {
			msg = al.Message
		}
	}
	a.mu.Unlock()
	if strings.Count(msg, "🔍 Разбор угрозы:") != 1 {
		t.Fatalf("должен быть ровно один блок разбора: %q", msg)
	}
	if !strings.Contains(msg, "статус: удалена") {
		t.Fatalf("нет свежего статуса лечения: %q", msg)
	}
	if strings.Contains(msg, "в карантине") {
		t.Fatalf("старый разбор не заменён: %q", msg)
	}
	if !strings.Contains(msg, "Проверьте, удалена ли угроза") {
		t.Fatalf("база тревоги потеряна: %q", msg)
	}
}
