package agent

import (
	"log"
	"os"
	"path/filepath"
	"sync"
)

// Shortcuts of the local console (console.go). The installer creates the
// Start menu item, but agents update themselves by replacing the executable
// (selfUpdate) — the installer does not run, so an updated agent would get no
// shortcut. The service therefore keeps them itself (1.0.44):
//
//   - Start menu (all users): «NetMonitor Agent — локальная консоль» on every agent;
//   - Desktop (all users): the same on a main agent only — it is the computer
//     the administrator works on at the client; removed when the agent stops
//     being the main one.
//
// The console asks for administrator rights itself, so the shortcuts are
// harmless for ordinary users (they cannot pass UAC).

// ConsoleShortcutName: the file name of the shortcuts.
const ConsoleShortcutName = "NetMonitor Agent — локальная консоль.lnk"

// shortcutOps: the file system calls (replaced in tests).
type shortcutOps struct {
	supported bool
	startMenu func() string // the common Programs folder
	desktop   func() string // the common Desktop folder
	exe       func() (string, error)
	create    func(lnk, target, args, desc string) error
	exists    func(string) bool
	remove    func(string) error
}

var shortcuts = shortcutOps{
	supported: shortcutsSupported,
	startMenu: func() string {
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return filepath.Join(pd, `Microsoft\Windows\Start Menu\Programs`)
	},
	desktop: func() string {
		pub := os.Getenv("PUBLIC")
		if pub == "" {
			pub = `C:\Users\Public`
		}
		return filepath.Join(pub, "Desktop")
	},
	exe:    os.Executable,
	create: createShortcut,
	exists: func(p string) bool { _, err := os.Stat(p); return err == nil },
	remove: os.Remove,
}

var shortcutMu sync.Mutex

const consoleShortcutDesc = "Связь с NetMonitor, настройки агента, агенты сети за главным агентом"

// syncShortcuts creates the missing console shortcuts and removes the desktop
// one from an agent that is not the main one any more.
func syncShortcuts(main bool) {
	o := shortcuts
	if !o.supported {
		return
	}
	shortcutMu.Lock()
	defer shortcutMu.Unlock()
	exe, err := o.exe()
	if err != nil {
		return
	}
	want := map[string]bool{filepath.Join(o.startMenu(), ConsoleShortcutName): true}
	desk := filepath.Join(o.desktop(), ConsoleShortcutName)
	if main {
		want[desk] = true
	} else if o.exists(desk) {
		if err := o.remove(desk); err == nil {
			log.Printf("Ярлык локальной консоли убран с рабочего стола: агент больше не главный")
		}
	}
	for lnk := range want {
		if o.exists(lnk) {
			continue
		}
		if err := o.create(lnk, exe, "console", consoleShortcutDesc); err != nil {
			log.Printf("Ярлык локальной консоли не создан (%s): %v", lnk, err)
			continue
		}
		log.Printf("Создан ярлык локальной консоли: %s", lnk)
	}
}

// RemoveShortcuts: «NetMonitorAgent.exe uninstall».
func RemoveShortcuts() {
	o := shortcuts
	if !o.supported {
		return
	}
	o.remove(filepath.Join(o.startMenu(), ConsoleShortcutName))
	o.remove(filepath.Join(o.desktop(), ConsoleShortcutName))
}
