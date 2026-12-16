package agent

import (
	"strings"
	"testing"
	"time"
)

// 1.0.132: TINV — инвентарь задания планировщика: поля уходят в Tasks,
// действие дублируется в поток (как раньше TASK — scriptEvent проверяет
// скрипт); TINVK — маркер полного снимка (даже пустого).
func TestParseTINV(t *testing.T) {
	out := `TINV	path=MyTask	user=SYSTEM	run=Highest	state=Ready	exec=C:/tools/b.ps1	args=--run	dir=C:/work	last=2026-11-29T10:00:00Z	next=	result=0
TINVK	end=1
`
	r := parseThreat(out, time.Now())
	if !r.TasksOK {
		t.Fatal("TasksOK не установлен")
	}
	if len(r.Tasks) != 1 {
		t.Fatalf("tasks: %d", len(r.Tasks))
	}
	tk := r.Tasks[0]
	if tk.Path != "MyTask" || tk.Exec != "C:/tools/b.ps1" || tk.Args != "--run" ||
		tk.User != "SYSTEM" || tk.Run != "Highest" || tk.Result != "0" || tk.Src != "windows" {
		t.Fatalf("task: %+v", tk)
	}
	if len(r.Cmds) != 1 || r.Cmds[0].Src != "task" || r.Cmds[0].Parent != "MyTask" {
		t.Fatalf("cmds: %+v", r.Cmds)
	}
}

// 1.0.162: вывод без команд, но с инвентарём заданий (TINVK) — сохраняем:
// тихий сервер без запусков скриптов иначе никогда не пришлёт Шедулер.
func TestKeepThreatRaw(t *testing.T) {
	onlyTasks := parseThreat("TINVK\tend=1\n", time.Now())
	if !onlyTasks.TasksOK {
		t.Fatal("TasksOK не установлен")
	}
	if keepThreatRaw(onlyTasks, true) != true {
		t.Error("инвентарь заданий без команд должен сохраняться")
	}
	if keepThreatRaw(onlyTasks, false) {
		t.Error("инвентарь выключен — сохранять нечего")
	}
	withCmd := parseThreat("TINV\tpath=MyTask\tuser=SYSTEM\trun=Highest\tstate=Ready\texec=C:/tools/b.ps1\targs=--run\tdir=C:/work\tlast=2026-11-29T10:00:00Z\tnext=\tresult=0\nTINVK\tend=1\n", time.Now())
	if len(withCmd.Cmds) == 0 {
		t.Fatal("команды не разобраны")
	}
	if !keepThreatRaw(withCmd, false) {
		t.Error("с командами вывод сохраняется всегда")
	}
	if keepThreatRaw(parseThreat("", time.Now()), true) {
		t.Error("пустой вывод не сохраняется")
	}
	if keepThreatRaw(nil, true) {
		t.Error("nil не сохраняется")
	}
}

// 41/2: TINF — инвентарь собрать не удалось (упали и cmdlet, и COM-фолбэк):
// текст ошибки уходит на сервер (TasksErr → reason=tasks-error), TasksOK не
// ставится, но вывод сохраняется — иначе сервер видит лишь no-inventory.
func TestParseTINF(t *testing.T) {
	out := "TINF\te=нет команды Get-ScheduledTask; Schedule.Service: отказ\n"
	r := parseThreat(out, time.Now())
	if r.TasksOK {
		t.Fatal("TasksOK не должен быть установлен")
	}
	if !strings.Contains(r.TasksErr, "Schedule.Service") || !strings.Contains(r.TasksErr, "Get-ScheduledTask") {
		t.Fatalf("TasksErr: %q", r.TasksErr)
	}
	if !keepThreatRaw(r, true) {
		t.Fatal("вывод с ошибкой инвентаря должен сохраняться")
	}
	if keepThreatRaw(r, false) {
		t.Fatal("без inv ошибка инвентаря не сохраняется")
	}
	// маркеры в одном выводе (теоретически): приоритет у успеха решает
	// secMonitor.runScripts, парсер лишь фиксирует оба факта
	mix := parseThreat("TINF\te=x\nTINVK\tend=1\n", time.Now())
	if !mix.TasksOK || !strings.Contains(mix.TasksErr, "x") {
		t.Fatalf("mix: ok=%v err=%q", mix.TasksOK, mix.TasksErr)
	}
}
