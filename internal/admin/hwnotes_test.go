package admin

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

const (
	noteCIM  = "ESXi не отдаёт состояние RAID и дисков: не установлен CIM-провайдер производителя сервера (есть в образах ESXi от Dell, HPE, Lenovo; для LSI/Broadcom — отдельный VIB) или выключена служба CIM: esxcli system wbem set --enable true. Проверьте в веб-интерфейсе ESXi: Monitor → Hardware → Storage. Без провайдера используйте источник «iDRAC / iLO (Redfish)» или «SSH»."
	noteCtlA = "172.29.0.32: RAID-контроллер MegaRAID SAS Invader Controller (vmhba0) виден, но состояние его массивов и дисков ESXi не сообщает — отказ диска останется незамеченным. Другой путь — storcli / perccli для ESXi и источник «SSH», у Dell — iDRAC (Redfish)."
	noteCtlB = "esx02.local: RAID-контроллер PERC H730P Mini (vmhba2) виден, но состояние его массивов и дисков ESXi не сообщает — отказ диска останется незамеченным. Другой путь — storcli / perccli для ESXi и источник «SSH», у Dell — iDRAC (Redfish)."
	noteSEL  = "172.29.0.32: Журнал оборудования (SEL) через ESXi не прочитан: нужна привилегия «Host.Config.Settings» (Host → Configuration → Change settings). Она же разрешает менять настройки хоста — выдавайте её отдельной роли мониторинга, только если журнал нельзя читать через iDRAC / iLO."
)

// Подпись заметки (1.0.304): адрес хоста и модель контроллера в начале не
// влияют, разные заметки — разные подписи.
func TestHWNoteSig(t *testing.T) {
	if a, b := hwNoteSig(noteCtlA), hwNoteSig(noteCtlB); a == "" || a != b {
		t.Fatalf("один тип заметки на разных хостах: %q %q", a, b)
	}
	if hwNoteSig("172.29.0.33: "+noteCIM) != hwNoteSig("esx01: "+noteCIM) || hwNoteSig(noteCIM) != hwNoteSig("172.29.0.33: "+noteCIM) {
		t.Fatal("префикс хоста попал в подпись")
	}
	seen := map[string]bool{}
	for _, n := range []string{noteCIM, noteCtlA, noteSEL} {
		s := hwNoteSig(n)
		if seen[s] {
			t.Fatalf("разные заметки — одна подпись: %s", n)
		}
		seen[s] = true
	}
	if hwNoteSig("  ") != "" {
		t.Fatal("пустая заметка")
	}
}

// «✓ OK, больше не показывать»: скрыта на всех хостах, сохраняется при
// записи настроек, «Показать снова» возвращает.
func TestHWNotesHideAPI(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.agents = map[string]*AgentRec{
		"h1": {ID: "h1", Source: "hardware", Report: &report.Report{Hardware: &report.Hardware{Source: "esxi", Notes: []string{noteCtlA, noteSEL}}}},
		"h2": {ID: "h2", Source: "hardware", Report: &report.Report{Hardware: &report.Hardware{Source: "esxi", Notes: []string{noteCtlB}}}},
	}
	a.mu.Unlock()
	post := func(path, body string) *httptest.ResponseRecorder {
		rw := httptest.NewRecorder()
		a.apiRouter(rw, httptest.NewRequest("POST", path, strings.NewReader(body)))
		return rw
	}
	body, _ := json.Marshal(map[string]string{"text": noteCtlA})
	if rw := post("/api/hw-notes/hide", string(body)); rw.Code != 200 {
		t.Fatalf("hide: %d %s", rw.Code, rw.Body)
	}
	vis := func(id string) []hwNote {
		a.mu.RLock()
		defer a.mu.RUnlock()
		return a.hwNotesLocked(a.agents[id])
	}
	if n := vis("h1"); len(n) != 1 || n[0].Text != noteSEL {
		t.Fatalf("h1: %+v", n)
	}
	if n := vis("h2"); len(n) != 0 {
		t.Fatalf("h2 (другой хост, тот же тип): %+v", n)
	}
	// общая форма настроек не стирает скрытые заметки
	a.mu.RLock()
	s := a.data.Settings
	a.mu.RUnlock()
	s.HWNotesHidden = nil
	sb, _ := json.Marshal(s)
	if rw := post("/api/settings", string(sb)); rw.Code != 200 {
		t.Fatalf("settings: %d %s", rw.Code, rw.Body)
	}
	a.mu.RLock()
	kept := len(a.data.Settings.HWNotesHidden)
	sig := ""
	if kept > 0 {
		sig = a.data.Settings.HWNotesHidden[0].Sig
	}
	a.mu.RUnlock()
	if kept != 1 {
		t.Fatalf("после сохранения настроек скрытых: %d", kept)
	}
	if rw := post("/api/hw-notes/unhide", `{"sig":"`+sig+`"}`); rw.Code != 200 || !strings.Contains(rw.Body.String(), `"ok":true`) {
		t.Fatalf("unhide: %d %s", rw.Code, rw.Body)
	}
	if n := vis("h2"); len(n) != 1 {
		t.Fatalf("после «Показать снова»: %+v", n)
	}
}
