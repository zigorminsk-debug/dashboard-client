package agent

import (
	"testing"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Переключатель «Разрешать удалённые команды на агентах» (Reply.CommandsSet):
// агент применяет к своей конфигурации только по TLS и только при изменении.
func TestApplyCommandsSet(t *testing.T) {
	cfg := &Config{Server: "srv.example.by:8766", AllowCommands: false} // NormalizeServer → https://

	// сервер просит разрешить — применяется
	if !cfg.applyCommandsSet(&report.Reply{CommandsSet: true, AllowCommands: true}) {
		t.Fatal("allow not applied")
	}
	if !cfg.AllowCommands {
		t.Fatal("flag not changed")
	}

	// то же значение — повторного применения нет
	if cfg.applyCommandsSet(&report.Reply{CommandsSet: true, AllowCommands: true}) {
		t.Fatal("same value applied twice")
	}

	// сервер запрещает — применяется
	if !cfg.applyCommandsSet(&report.Reply{CommandsSet: true, AllowCommands: false}) || cfg.AllowCommands {
		t.Fatal("forbid not applied")
	}

	// CommandsSet=false (сервер старой версии) — ничего не делает
	if cfg.applyCommandsSet(&report.Reply{AllowCommands: true}) || cfg.AllowCommands {
		t.Fatal("applied without CommandsSet")
	}

	// http-сервер — не применяется (команды всё равно не работают без TLS)
	cfg.AllowCommands = false
	cfg.Server = "http://srv.example.by:8766"
	if cfg.applyCommandsSet(&report.Reply{CommandsSet: true, AllowCommands: true}) || cfg.AllowCommands {
		t.Fatal("applied over plain http")
	}
}
