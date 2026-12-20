package admin

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func wuApp(t *testing.T, wu *report.WinUpdate) (*App, string) {
	t.Helper()
	a := newTestApp(t)
	a.mu.Lock()
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", AgentKey: "k1"}}
	a.mu.Unlock()
	rep := sampleReport()
	rep.StoppedSvcs, rep.Backups, rep.Apps, rep.Databases = nil, nil, nil, nil
	rep.WinUpdate = wu
	if _, err := a.handleReport("k1", "10.0.0.5", rep); err != nil {
		t.Fatal(err)
	}
	return a, firstAgentID(a)
}

func TestWinUpdateAlerts(t *testing.T) {
	now := time.Now()
	a, id := wuApp(t, &report.WinUpdate{CheckedAt: now, Pending: 5, Security: 2, LastInstall: now.Add(-60 * 24 * time.Hour), LastTitle: "2026-10 Cumulative Update"})
	al := activeAlert(a, "agent:"+id+":wu")
	if al == nil || !strings.Contains(al.Title, "не устанавливались 60 дн") || !strings.Contains(al.Message, "безопасности: 2") {
		t.Fatalf("wu alert: %+v", al)
	}
	// installed recently: the alert closes
	rep := sampleReport()
	rep.StoppedSvcs, rep.Backups, rep.Apps, rep.Databases = nil, nil, nil, nil
	rep.WinUpdate = &report.WinUpdate{CheckedAt: now, Pending: 1, LastInstall: now.Add(-2 * 24 * time.Hour)}
	a.handleReport("k1", "10.0.0.5", rep)
	if activeAlert(a, "agent:"+id+":wu") != nil {
		t.Fatal("the alert must close after an installation")
	}
	// the threshold can be switched off
	a.mu.Lock()
	a.data.Settings.WUDays = 1000
	a.mu.Unlock()
	rep.WinUpdate = &report.WinUpdate{CheckedAt: now, Pending: 1, LastInstall: now.Add(-200 * 24 * time.Hour)}
	a.handleReport("k1", "10.0.0.5", rep)
	if activeAlert(a, "agent:"+id+":wu") != nil {
		t.Fatal("WUDays=1000 must switch the check off")
	}
	// Windows Update broken for more than a week; a failed job
	rep.WinUpdate = &report.WinUpdate{CheckedAt: now.Add(-10 * 24 * time.Hour), Error: "служба отключена",
		Job: &report.WUJob{ID: "j1", State: "failed", Finished: now.Add(-time.Hour), Message: "Ошибка установки: boom"}}
	a.handleReport("k1", "10.0.0.5", rep)
	if activeAlert(a, "agent:"+id+":wuerr") == nil || activeAlert(a, "agent:"+id+":wujob:j1") == nil {
		t.Fatal("wuerr / wujob alerts")
	}
	found := false
	for _, e := range a.events {
		if strings.Contains(e.Title, "обновления Windows не установлены") {
			found = true
		}
	}
	if !found {
		t.Error("the failed job is not in the journal")
	}
}

func TestWinUpdateRebootHoldsOfflineAlert(t *testing.T) {
	now := time.Now()
	a, id := wuApp(t, &report.WinUpdate{CheckedAt: now, Job: &report.WUJob{ID: "j", State: "rebooting", RebootAt: now.Add(-10 * time.Minute)}})
	a.mu.Lock()
	a.agents[id].LastSeen = now.Add(-30 * time.Minute)
	a.checkAgentsOfflineLocked()
	a.mu.Unlock()
	if activeAlert(a, "agent:"+id+":offline") != nil {
		t.Fatal("offline alert while restarting after the updates")
	}
	a.mu.Lock()
	a.agents[id].Report.WinUpdate.Job.RebootAt = now.Add(-2 * time.Hour)
	a.checkAgentsOfflineLocked()
	a.mu.Unlock()
	if activeAlert(a, "agent:"+id+":offline") == nil {
		t.Fatal("no offline alert an hour after the planned restart")
	}
}

func TestWinUpdatesAPI(t *testing.T) {
	now := time.Now()
	a, id := wuApp(t, &report.WinUpdate{CheckedAt: now, Pending: 3, Security: 1, LastInstall: now.Add(-50 * 24 * time.Hour)})
	w := httptest.NewRecorder()
	a.apiWinUpdates(w, httptest.NewRequest("GET", "/api/winupdates", nil))
	var res struct {
		Items    []WUItemRow `json:"items"`
		WarnDays int         `json:"warnDays"`
	}
	json.Unmarshal(w.Body.Bytes(), &res)
	if len(res.Items) != 1 || res.Items[0].State != "err" || res.Items[0].SinceDays != 50 || res.WarnDays != 45 || res.Items[0].Client != "Альфа" {
		t.Fatalf("%s", w.Body.String())
	}
	post := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		a.apiWinUpdatesInstall(w, httptest.NewRequest("POST", "/api/winupdates/install", bytes.NewBufferString(body)))
		return w
	}
	at := strconv.FormatInt(now.Add(8*time.Hour).Unix(), 10)
	if w := post(`{"agents":["` + id + `","nope"],"at":` + at + `,"reboot":true,"warn":15}`); w.Code != 200 || !strings.Contains(w.Body.String(), `"queued":["SRV1"]`) || !strings.Contains(w.Body.String(), "nope: агент не найден") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	a.mu.RLock()
	cmd := a.commands[len(a.commands)-1]
	a.mu.RUnlock()
	if cmd.Action != "wu-install" || cmd.Arg != "at="+at+";reboot=1;warn=15" {
		t.Fatalf("%+v", cmd.Command)
	}
	if w := post(`{"agents":["` + id + `"],"at":` + strconv.FormatInt(now.Add(-time.Hour).Unix(), 10) + `}`); w.Code != 400 {
		t.Errorf("past time: %d", w.Code)
	}
	if w := post(`{"agents":["` + id + `"],"action":"scan"}`); w.Code != 200 || !strings.Contains(w.Body.String(), `"queued":["SRV1"]`) {
		t.Errorf("scan: %s", w.Body.String())
	}
	// the generic command API checks the arguments too
	a.mu.Lock()
	_, err1 := a.queueCommandLocked(id, "wu-install", "at=1;rm -rf")
	_, err2 := a.queueCommandLocked(id, "wu-scan", "x")
	a.agents[id].Report.WinUpdate = nil
	_, err3 := a.queueCommandLocked(id, "wu-scan", "")
	a.mu.Unlock()
	if err1 == nil || err2 == nil || err3 == nil || !strings.Contains(err3.Error(), "1.0.48") {
		t.Errorf("%v / %v / %v", err1, err2, err3)
	}
}

func TestNextWindowStart(t *testing.T) {
	now := time.Date(2026, 12, 4, 15, 0, 0, 0, time.Local) // Friday
	ws := []MaintWindow{{Days: []int{6}, From: "01:00", To: "05:00"}, {From: "23:00", To: "23:30"}}
	if got := nextWindowStart(ws, now); !got.Equal(time.Date(2026, 12, 4, 23, 0, 0, 0, time.Local)) {
		t.Errorf("%v", got)
	}
	if got := nextWindowStart(ws[:1], now); !got.Equal(time.Date(2026, 12, 5, 1, 0, 0, 0, time.Local)) {
		t.Errorf("%v", got)
	}
	if !nextWindowStart(nil, now).IsZero() {
		t.Error("no windows")
	}
}

// TestWinUpdateSkipLinux — Linux-агент 1.0.202 и старше прикладывал к отчёту
// ошибку заглушки Windows Update («проверка не завершилась…»), и сервер звал
// «Центр обновления Windows не работает» на Linux-сервере (Vinchin и др.).
// Теперь для Linux-агентов WU-тревоги не поднимаются вовсе (агент 1.0.203
// заглушку не запускает; сервер — вторая линия защиты).
func TestWinUpdateSkipLinux(t *testing.T) {
	now := time.Now()
	a, id := wuApp(t, &report.WinUpdate{CheckedAt: now.Add(-10 * 24 * time.Hour), Error: "проверка не завершилась (нет ответа от Центра обновления Windows)"})
	if activeAlert(a, "agent:"+id+":wuerr") == nil {
		t.Fatal("на Windows wuerr поднимается")
	}
	rep := sampleReport()
	rep.StoppedSvcs, rep.Backups, rep.Apps, rep.Databases = nil, nil, nil, nil
	rep.OS = "Rocky Linux 9.2 (Blue Onyx)"
	rep.WinUpdate = &report.WinUpdate{CheckedAt: now.Add(-10 * 24 * time.Hour), Error: "проверка не завершилась (нет ответа от Центра обновления Windows)"}
	a.handleReport("k1", "10.0.0.5", rep)
	if activeAlert(a, "agent:"+id+":wuerr") != nil {
		t.Fatal("на Linux wuerr подниматься не должен")
	}
}
