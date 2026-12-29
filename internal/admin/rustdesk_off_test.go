package admin

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// 1.0.291: флажок клиента «Устанавливать RustDesk» выключен — RustDesk не
// ставится ни автоматически при обновлении агента на ПК, ни командой; уже
// стоящий не удаляется; у других клиентов всё как раньше; флажок переносится
// шаблоном и сохраняется в JSON.
func TestRustDeskOffPerClient(t *testing.T) {
	a := newTestApp(t)
	off := &Client{ID: "c1", Name: "Альфа", RustDeskOff: true}
	on := &Client{ID: "c2", Name: "Бета"}
	a.data.Clients = []*Client{off, on}
	pc := func(id, client, rd string) *AgentRec {
		rec := &AgentRec{ID: id, ClientID: client, Hostname: id,
			Report: &report.Report{OS: "Microsoft Windows 11 Pro", AgentVersion: "1.0.291", RustDeskID: rd, CommandsEnabled: true}}
		a.agents[id] = rec
		return rec
	}
	a.commands = nil
	r1 := pc("ag1", "c1", "")
	a.autoRustDeskLocked(r1, "1.0.290")
	if len(r1.Commands) != 0 {
		t.Fatalf("клиент с выключенным RustDesk получил команду: %+v", r1.Commands)
	}
	if _, _, err := a.queueLocked("ag1", "rustdesk-install", "", nil); err == nil || !strings.Contains(err.Error(), "Альфа") {
		t.Fatalf("ручная установка должна быть отклонена с именем клиента: %v", err)
	}
	// удаление по-прежнему доступно
	if _, _, err := a.queueLocked("ag1", "rustdesk-uninstall", "", nil); err != nil {
		t.Fatalf("удаление RustDesk должно работать: %v", err)
	}
	// уже установленный не удаляется автоматически
	r3 := pc("ag3", "c1", "123456789")
	a.autoRustDeskLocked(r3, "1.0.290")
	if len(r3.Commands) != 0 {
		t.Fatalf("стоящий RustDesk трогать нельзя: %+v", r3.Commands)
	}
	// другой клиент — как раньше
	r2 := pc("ag2", "c2", "")
	a.autoRustDeskLocked(r2, "1.0.290")
	if len(r2.Commands) != 1 || r2.Commands[0].Action != "rustdesk-install" {
		t.Fatalf("у клиента с включённым флажком установка должна идти: %+v", r2.Commands)
	}
	// шаблон и JSON
	if tpl := templateFromClient(off); !tpl.RustDeskOff {
		t.Fatal("шаблон не перенёс RustDeskOff")
	}
	b, _ := json.Marshal(off)
	if !strings.Contains(string(b), `"rustdeskOff":true`) {
		t.Fatalf("json: %s", b)
	}
	js, err := os.ReadFile("web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`data-k="rustdeskOff" data-inv="1"`, `${isPc && !rdOff ? `, `data-cmd="rustdesk-uninstall"`} {
		if !strings.Contains(string(js), want) {
			t.Errorf("app.js: нет %q", want)
		}
	}
}
