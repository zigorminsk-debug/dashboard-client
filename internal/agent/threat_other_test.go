//go:build !windows

package agent

import "testing"

// 1.0.132: инвентарь cron/systemd — непустые пути, уникальные ключи (файл:номер
// и юнит:номер), без паники на любом окружении.
func TestLinuxTasks(t *testing.T) {
	ts := linuxTasks()
	seen := map[string]bool{}
	for _, x := range ts {
		if x.Path == "" || x.Exec == "" || (x.Src != "cron" && x.Src != "systemd") {
			t.Fatalf("task: %+v", x)
		}
		if seen[x.Path] {
			t.Fatalf("дубль пути: %s", x.Path)
		}
		seen[x.Path] = true
	}
}
