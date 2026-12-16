package admin

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"
)

// TestStripBrokenPsdiag — испорченные старым агентом строки «◆» вычищаются
// из инцидентов при загрузке; нормальные (новый агент) и путь скрипта —
// остаются.
func TestStripBrokenPsdiag(t *testing.T) {
	bad := "Антивирус обнаружил угрозы. Проверьте, удалена ли угроза.\n" +
		"🔍 PowerShell 4104: \ufffd\ufffd\ufffd Scriptblock (1 из 4): …\n" +
		"🔍 Расположение скрипта: C:\\Temp\\evil.ps1"
	want := "Антивирус обнаружил угрозы. Проверьте, удалена ли угроза.\n" +
		"🔍 Расположение скрипта: C:\\Temp\\evil.ps1"
	if got := stripBrokenPsdiag(bad); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	good := "текст\n🔍 PowerShell 4104: Создание текста Scriptblock (4 из 4):"
	if got := stripBrokenPsdiag(good); got != good {
		t.Fatalf("нормальная строка удалена: %q", got)
	}
	if got := stripBrokenPsdiag("просто текст"); got != "просто текст" {
		t.Fatalf("изменён чистый текст: %q", got)
	}
}

// 1.0.169: apiIncidents отдаёт alertId — кнопки журнала инцидентов
// («Беру в работу» / «Подтвердить» / «✅ ОК») шлют id тревоги, а не
// инцидента; у открытого инцидента — активная тревога, у закрытого — та,
// что его закрыла.
func TestIncidentAlertID(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	a.incidents = append(a.incidents,
		&Incident{ID: "in1", Start: now, Title: "открытый"},
		&Incident{ID: "in2", Start: now.Add(-time.Hour), End: &now, Title: "закрытый"})
	a.alerts = append(a.alerts,
		&Alert{ID: "al1", Key: "agent:x:threat", IncidentID: "in1", Active: true},
		&Alert{ID: "al2", Key: "agent:x:cpu", IncidentID: "in2"})
	r := httptest.NewRequest("GET", "/api/incidents?limit=500", nil)
	w := httptest.NewRecorder()
	a.apiIncidents(w, r)
	var out []map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("json: %v; body=%.300s", err, w.Body.String())
	}
	got := map[string]string{}
	for _, m := range out {
		id, _ := m["id"].(string)
		aid, _ := m["alertId"].(string)
		got[id] = aid
	}
	if got["in1"] != "al1" {
		t.Errorf("открытый: alertId=%q, ждали al1", got["in1"])
	}
	if got["in2"] != "al2" {
		t.Errorf("закрытый: alertId=%q, ждали al2", got["in2"])
	}
}
