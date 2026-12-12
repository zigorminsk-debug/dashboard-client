package agent

import (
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
