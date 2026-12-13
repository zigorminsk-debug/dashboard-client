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

// TestPsDiagQueue — без пути в тексте события команда уходит агенту; с путём — не уходит.
func TestPsDiagQueue(t *testing.T) {
	a := newTestApp(t)
	a.agents["ag1"] = &AgentRec{ID: "ag1", Hostname: "pc1"}
	a.mu.Lock()
	a.psDiagQueueLocked("ag1", "av:1", "Trojan amsi:\\Device\\x\\powershell.exe") // пути к файлу нет
	if len(a.psDiag) != 1 {
		a.mu.Unlock()
		t.Fatalf("psDiag: %#v", a.psDiag)
	}
	a.psDiagQueueLocked("ag1", "av:2", "найден C:\\Users\\a\\x.ps1") // путь уже есть
	if len(a.psDiag) != 1 {
		a.mu.Unlock()
		t.Fatalf("со вторым путём очередь не должна расти: %#v", a.psDiag)
	}
	a.mu.Unlock()
	_ = time.Now
}
