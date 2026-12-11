package admin

import (
	"testing"
	"time"
)

// 1.0.125: при обновлении агента на ПК (в отчёте другая версия) сервер сам
// ставит в очередь rustdesk-install, если RustDesk не установлен — как кнопка
// «⬇ Установить RustDesk», но без участия администратора.
func TestAutoRustDeskOnAgentUpdate(t *testing.T) {
	a := newTestApp(t)
	a.data.Settings.AgentKey = "k"
	send := func(host, ver, os, rdID string, cmds bool) {
		t.Helper()
		r := idReport(host, "m-"+host, time.Now().Add(-time.Hour))
		r.AgentVersion, r.OS, r.RustDeskID, r.CommandsEnabled = ver, os, rdID, cmds
		if _, err := a.handleReport("k", "26.1.1.50", r); err != nil {
			t.Fatal(err)
		}
	}
	queued := func() int {
		// команда уходит агенту уже с ответом на этот же отчёт (из очереди —
		// в журнал команд), поэтому считаем по CommandLog, а не по pending
		a.mu.RLock()
		defer a.mu.RUnlock()
		n := 0
		for _, rec := range a.agents {
			for _, cl := range rec.Commands {
				if cl.Action == "rustdesk-install" {
					n++
				}
			}
		}
		return n
	}

	// первая постановка агента на учёт — это не «обновление», не ставим
	send("PC-A", "1.0.124", "windows", "", true)
	if n := queued(); n != 0 {
		t.Fatalf("первый отчёт не должен ставить RustDesk, в очереди %d", n)
	}
	// агент обновился и RustDesk нет — ставим
	send("PC-A", "1.0.125", "windows", "", true)
	if n := queued(); n != 1 {
		t.Fatalf("после обновления нужна ровно одна установка, в очереди %d", n)
	}
	// та же версия и уже поставленная команда — повторов нет
	send("PC-A", "1.0.125", "windows", "", true)
	send("PC-A", "1.0.125", "windows", "", true)
	if n := queued(); n != 1 {
		t.Fatalf("повторные отчёты той же версии не должны дублировать установку, в очереди %d", n)
	}
	// RustDesk уже установлен (есть ID) — не ставим
	send("PC-B", "1.0.124", "windows", "", true)
	send("PC-B", "1.0.125", "windows", "432430822", true)
	// не Windows — не ставим
	send("PC-C", "1.0.124", "linux", "", true)
	send("PC-C", "1.0.125", "linux", "", true)
	// удалённые команды запрещены — очередь не создаётся
	send("PC-D", "1.0.124", "windows", "", false)
	send("PC-D", "1.0.125", "windows", "", false)
	if n := queued(); n != 1 {
		t.Fatalf("условия (ID, ОС, команды) нарушены, в очереди %d", n)
	}
	// агент обновился с версии, которая ещё не поддерживает команду, — новая
	// версия её поддерживает, ставим
	send("PC-E", "1.0.89", "windows", "", true)
	send("PC-E", "1.0.125", "windows", "", true)
	if n := queued(); n != 2 {
		t.Fatalf("обновление со старой версии должно поставить установку, в очереди %d", n)
	}
}
