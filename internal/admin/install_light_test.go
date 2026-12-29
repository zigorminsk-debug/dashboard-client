package admin

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// 1.0.295: галочка «Лёгкая версия агента» в окне установки — команда
// главному агенту с InstallTask.Light; главный агент, который этого не умеет
// (нет Report.InstallLight), не получает команду: он поставил бы полную
// версию туда, где нужна только мониторинговая.
func TestInstallLight(t *testing.T) {
	a, dc := installSetup(t)
	w := lanPost(a, "install", `{"key":"aa:bb","login":"admin","password":"pw","light":true}`)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "не умеет ставить лёгкую версию") {
		t.Fatalf("старый главный агент: %d %s", w.Code, w.Body)
	}
	a.mu.Lock()
	n := len(a.installs)
	a.mu.Unlock()
	if n != 0 {
		t.Fatal("команда поставлена старому главному агенту")
	}
	a.mu.Lock()
	dc.Report.InstallLight = true
	a.mu.Unlock()
	w = lanPost(a, "install", `{"key":"aa:bb","login":"admin","password":"pw","light":true}`)
	if w.Code != 200 {
		t.Fatalf("install light: %d %s", w.Code, w.Body)
	}
	if v := lanGet(t, a); len(v.Installs) != 1 || !v.Installs[0].Light {
		t.Fatalf("прогресс без отметки Light: %+v", v.Installs)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	var task report.InstallTask
	found := false
	for _, c := range a.commands {
		if c.AgentID == dc.ID && c.Action == "install-agent" {
			found = true
			if err := json.Unmarshal([]byte(c.Arg), &task); err != nil {
				t.Fatal(err)
			}
		}
	}
	if !found || !task.Light || task.Target != "192.168.0.20" {
		t.Fatalf("команда: found=%v %+v", found, task)
	}
}

// Пакетная установка: Light уходит в команду; без галочки — как раньше.
func TestInstallBatchLight(t *testing.T) {
	a, dc := installSetup(t)
	a.mu.Lock()
	dc.Report.InstallBatch, dc.Report.InstallLight = true, true
	a.mu.Unlock()
	if w := lanPost(a, "install-batch", `{"keys":["aa:bb"],"login":"admin","password":"pw","method":"win","light":true}`); w.Code != 200 {
		t.Fatalf("batch: %d %s", w.Code, w.Body)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	found := false
	for _, c := range a.commands {
		var task report.InstallTask
		json.Unmarshal([]byte(c.Arg), &task)
		if c.AgentID == dc.ID && c.Action == "install-agent" {
			found = true
			if !task.Light || len(task.Batch) != 1 {
				t.Fatalf("batch task: %+v", task)
			}
		}
	}
	if !found {
		t.Fatal("пакетная команда не поставлена")
	}
}
