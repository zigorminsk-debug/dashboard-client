package admin

import (
	"os"
	"strings"
	"testing"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// 1.0.293: лёгкая версия агента (только мониторинг) — панель узнаёт её по
// agentVariant, не ставит ей команды (ни вручную, ни автоматически: RustDesk,
// «Обновить все агенты»), показывает отметку Light и второй скрипт установки.
func TestLightAgent(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа"}}
	light := &AgentRec{ID: "l1", ClientID: "c1", Hostname: "SRV-L",
		Report: &report.Report{OS: "Microsoft Windows Server 2022", AgentVersion: "1.0.293", AgentVariant: "light", RustDeskID: "123456789"}}
	legacy := &AgentRec{ID: "l2", ClientID: "c1", Hostname: "SRV-OLD",
		Report: &report.Report{OS: "Microsoft Windows Server 2008 R2", AgentVersion: "1.0.293", AgentVariant: "legacy-light"}}
	full := &AgentRec{ID: "f1", ClientID: "c1", Hostname: "SRV-F",
		Report: &report.Report{OS: "Microsoft Windows Server 2022", AgentVersion: "1.0.293", AgentVariant: "", CommandsEnabled: true}}
	old := &AgentRec{ID: "f2", ClientID: "c1", Hostname: "SRV-LEG",
		Report: &report.Report{OS: "Microsoft Windows Server 2012", AgentVersion: "1.0.293", AgentVariant: "legacy", CommandsEnabled: true}}
	for _, r := range []*AgentRec{light, legacy, full, old} {
		a.agents[r.ID] = r
	}
	if !light.isLight() || !legacy.isLight() || full.isLight() || old.isLight() {
		t.Fatal("isLight: light и legacy-light — лёгкие, обычная и legacy — нет")
	}
	a.commands = nil
	for _, act := range []string{"refresh", "reboot", "update-agent", "rustdesk-uninstall"} {
		if _, _, err := a.queueLocked("l1", act, "", nil); err == nil || !strings.Contains(err.Error(), "лёгкая версия") {
			t.Fatalf("%s: лёгкому агенту команда не ставится, ошибка %v", act, err)
		}
	}
	if _, _, err := a.queueLocked("f1", "refresh", "", nil); err != nil {
		t.Fatalf("полному агенту команды как раньше: %v", err)
	}
	// сервер с RustDesk обновился: лёгкому агенту удаление не ставится
	a.autoRustDeskLocked(light, "1.0.292")
	if len(light.Commands) != 0 {
		t.Fatalf("лёгкому агенту автоматических команд быть не должно: %+v", light.Commands)
	}
	// установщик лёгкой версии — с 1.0.293
	if n := agentLightSetupName("1.0.292"); n != "" && agentSetupVersion("1.0.292") == "1.0.292" {
		t.Fatalf("до 1.0.293 лёгкой версии в релизе нет: %q", n)
	}
	if agentSetupVersion("1.0.293") == "1.0.293" {
		if n := agentLightSetupName("1.0.293"); n != "ZentrixCSL-Agent-Light-Setup-1.0.293.exe" {
			t.Fatalf("имя установщика: %q", n)
		}
		if u := agentLightSetupURL("1.0.293"); !strings.HasSuffix(u, "/releases/download/v1.0.293/ZentrixCSL-Agent-Light-Setup-1.0.293.exe") {
			t.Fatalf("ссылка: %q", u)
		}
	}
	js, err := os.ReadFile("web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"lightSetupName", "Лёгкая версия агента — только мониторинг (Light)", "ZentrixCSL-Agent-Light-Setup", "isLightAgent(r)", "relayLight("} {
		if !strings.Contains(string(js), want) {
			t.Errorf("app.js: нет %q", want)
		}
	}
}
