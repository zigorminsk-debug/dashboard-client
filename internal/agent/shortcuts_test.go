package agent

import (
	"path/filepath"
	"testing"
)

// The service keeps the console shortcuts itself (an updated agent never runs
// the installer): the Start menu on every agent, the desktop on a main agent.
func TestSyncShortcuts(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{}
	saved := shortcuts
	defer func() { shortcuts = saved }()
	shortcuts = shortcutOps{
		supported: true,
		startMenu: func() string { return filepath.Join(dir, "menu") },
		desktop:   func() string { return filepath.Join(dir, "desk") },
		exe:       func() (string, error) { return `C:\Program Files\NetMonitor Agent\NetMonitorAgent.exe`, nil },
		create: func(lnk, target, args, desc string) error {
			files[lnk] = target + " " + args
			return nil
		},
		exists: func(p string) bool { _, ok := files[p]; return ok },
		remove: func(p string) error { delete(files, p); return nil },
	}
	menu, desk := filepath.Join(dir, "menu", ConsoleShortcutName), filepath.Join(dir, "desk", ConsoleShortcutName)

	syncShortcuts(false)
	if len(files) != 1 || files[menu] != `C:\Program Files\NetMonitor Agent\NetMonitorAgent.exe console` {
		t.Fatalf("plain agent: %v", files)
	}
	syncShortcuts(true)
	if len(files) != 2 || files[desk] == "" {
		t.Fatalf("main agent: %v", files)
	}
	// existing shortcuts are not recreated
	files[menu], files[desk] = "kept", "kept"
	syncShortcuts(true)
	if files[menu] != "kept" || files[desk] != "kept" {
		t.Fatalf("recreated: %v", files)
	}
	// not the main agent any more: the desktop shortcut goes, the menu stays
	syncShortcuts(false)
	if _, ok := files[desk]; ok || files[menu] != "kept" {
		t.Fatalf("after main: %v", files)
	}
	RemoveShortcuts()
	if len(files) != 0 {
		t.Fatalf("uninstall: %v", files)
	}
	// not Windows: nothing happens
	shortcuts.supported = false
	syncShortcuts(true)
	if len(files) != 0 {
		t.Fatalf("unsupported: %v", files)
	}
}
