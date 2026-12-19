package admin

// Подпись администратора в сообщении пользователям (1.0.67): окно на экране
// должно приходить «от администратора», а не от «Zentrix CSL». Имя того, кто
// отправил, приходит в заголовке X-NM-User (рабочее место администратора →
// сервер, remote.go) и дописывается в конец текста команды «msg».

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func TestMsgAdminSignature(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа"}}
	a.agents = map[string]*AgentRec{
		"a1": {ID: "a1", Hostname: "SRV", ClientID: "c1", LastSeen: now,
			Report: &report.Report{Hostname: "SRV", CommandsEnabled: true}},
		// рабочий компьютер пользователя: плашки туда не уходят (1.0.67)
		"a2": {ID: "a2", Hostname: "PC-01", ClientID: "c1", LastSeen: now,
			Report: &report.Report{Hostname: "PC-01", OS: "Windows 10 Pro", CommandsEnabled: true}},
	}
	// «💬 Сообщение» на карточке клиента: подпись в тексте команды, только серверы
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/clients/c1/msg", strings.NewReader(`{"text":"Перезагрузка в 18:00","timeout":60}`))
	r.Header.Set("X-NM-User", url.QueryEscape("Иван Петров"))
	a.apiClientMessage(w, r, "c1")
	if w.Code != 200 {
		t.Fatalf("client msg: %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"queued":["SRV"]`) {
		t.Errorf("PC must be skipped: %s", w.Body.String())
	}
	a.mu.Lock()
	cmds := a.takeCommandsLocked(a.agents["a1"])
	pc := a.takeCommandsLocked(a.agents["a2"])
	a.mu.Unlock()
	if len(pc) != 0 {
		t.Errorf("a PC received %d msg commands, want 0", len(pc))
	}
	if len(cmds) != 1 {
		t.Fatalf("queued %d commands, want 1", len(cmds))
	}
	if arg := cmds[0].Arg; !strings.HasPrefix(arg, "60|Перезагрузка в 18:00") || !strings.Contains(arg, "\n— администратор Иван Петров") {
		t.Errorf("signature missing: %q", arg)
	}
	// «💬» на странице агента: то же самое
	w = httptest.NewRecorder()
	r = httptest.NewRequest("POST", "/api/agents/a1/command", strings.NewReader(`{"action":"msg","arg":"Проверка"}`))
	r.Header.Set("X-NM-User", url.QueryEscape("admin2"))
	a.apiAgentCommand(w, r, "a1")
	if w.Code != 200 {
		t.Fatalf("agent msg: %d %s", w.Code, w.Body.String())
	}
	a.mu.Lock()
	cmds = a.takeCommandsLocked(a.agents["a1"])
	a.mu.Unlock()
	if len(cmds) != 1 {
		t.Fatalf("queued %d commands, want 1", len(cmds))
	}
	if arg := cmds[0].Arg; !strings.HasPrefix(arg, "300|Проверка") || !strings.Contains(arg, "\n— администратор admin2") {
		t.Errorf("signature missing: %q", arg)
	}
	// на ПК со страницы агента сообщение отправить МОЖНО (1.0.68, просьба
	// владельца): уведомления пользователям этого компьютера
	w = httptest.NewRecorder()
	a.apiAgentCommand(w, httptest.NewRequest("POST", "/api/agents/a2/command", strings.NewReader(`{"action":"msg","arg":"Проверка ПК"}`)), "a2")
	if w.Code != 200 {
		t.Errorf("PC msg from the agent page: %d %s, want 200", w.Code, w.Body.String())
	}
	a.mu.Lock()
	pcCmds := a.takeCommandsLocked(a.agents["a2"])
	a.mu.Unlock()
	if len(pcCmds) != 1 {
		t.Fatalf("PC queued %d commands, want 1", len(pcCmds))
	}
	if arg := pcCmds[0].Arg; !strings.HasPrefix(arg, "300|Проверка ПК") {
		t.Errorf("PC arg not normalized: %q", arg)
	}
	// без X-NM-User (отправка с самого сервера) подписи нет
	w = httptest.NewRecorder()
	a.apiClientMessage(w, httptest.NewRequest("POST", "/api/clients/c1/msg", strings.NewReader(`{"text":"Текст","timeout":60}`)), "c1")
	if w.Code != 200 {
		t.Fatalf("client msg no-user: %d %s", w.Code, w.Body.String())
	}
	a.mu.Lock()
	cmds = a.takeCommandsLocked(a.agents["a1"])
	a.mu.Unlock()
	if len(cmds) != 1 {
		t.Fatalf("queued %d commands, want 1", len(cmds))
	}
	if arg := cmds[0].Arg; strings.Contains(arg, "— администратор") {
		t.Errorf("unexpected signature without X-NM-User: %q", arg)
	}
}
