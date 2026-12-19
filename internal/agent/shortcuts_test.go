package agent

import (
	"path/filepath"
	"testing"
)

// The service keeps the console shortcuts itself (an updated agent never runs
// the installer), in the personal folders of the logged-on administrators
// only: the Start menu on every agent, the desktop on a main agent.
func TestSyncShortcuts(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{}
	saved := shortcuts
	defer func() { shortcuts, adminCache, commonCleaned = saved, map[string]adminInfo{}, false }()
	adminCache, commonCleaned = map[string]adminInfo{}, false

	const admin, user, domain = "S-1-5-21-1-1001", "S-1-5-21-1-1002", "S-1-5-21-2-1105"
	logged := []string{admin, user, domain}
	admins := map[string]bool{admin: true}
	known := map[string]bool{admin: true, user: true} // the domain controller is unreachable
	common := filepath.Join(dir, "all", ConsoleShortcutName)
	files[common] = "1.0.43 installer"
	pub := filepath.Join(dir, "public") // общий рабочий стол и меню «Пуск»
	shortcuts = shortcutOps{
		supported:    true,
		users:        func() []string { return logged },
		folder:       func(sid, kind string) string { return filepath.Join(dir, sid, kind) },
		isAdmin:      func(sid string) (bool, bool) { return admins[sid], known[sid] },
		common:       func() []string { return []string{common} },
		commonFolder: func(kind string) string { return filepath.Join(pub, kind) },
		exe:          func() (string, error) { return `C:\Program Files\Zentrix CSL Agent\NetMonitorAgent.exe`, nil },
		create: func(lnk, target, args, desc string) error {
			files[lnk] = target + " " + args
			return nil
		},
		exists: func(p string) bool { _, ok := files[p]; return ok },
		remove: func(p string) error { delete(files, p); return nil },
		state:  func() string { return filepath.Join(dir, "shortcuts.json") },
	}
	lnk := func(sid, kind string) string { return filepath.Join(dir, sid, kind, ConsoleShortcutName) }
	has := func(sid, kind string) bool { _, ok := files[lnk(sid, kind)]; return ok }

	assistDesk := filepath.Join(pub, scAssistDesk, AssistShortcutName)
	assistMenu := filepath.Join(pub, scAssistMenu, AssistShortcutName)
	// an ordinary agent: the Start menu of the administrator only, the common
	// installer shortcut is gone, the assist shortcut appears for everyone
	syncShortcuts(false)
	if len(files) != 3 || files[lnk(admin, scMenu)] != `C:\Program Files\Zentrix CSL Agent\NetMonitorAgent.exe console` {
		t.Fatalf("plain agent: %v", files)
	}
	if files[assistDesk] != `C:\Program Files\Zentrix CSL Agent\NetMonitorAgent.exe assist` || files[assistMenu] != files[assistDesk] {
		t.Fatalf("assist shortcuts: %v", files)
	}
	// the assist shortcut is created once: a deleted one is not put back
	delete(files, assistMenu)
	syncShortcuts(false)
	if _, ok := files[assistMenu]; ok {
		t.Fatal("a deleted assist shortcut was recreated")
	}
	files[assistMenu] = `C:\Program Files\Zentrix CSL Agent\NetMonitorAgent.exe assist`
	// the main agent: also the desktop of the administrator
	syncShortcuts(true)
	if len(files) != 4 || !has(admin, scDesk) || has(user, scDesk) || has(user, scMenu) {
		t.Fatalf("main agent: %v", files)
	}
	// a shortcut the administrator deleted is not put back
	delete(files, lnk(admin, scDesk))
	syncShortcuts(true)
	if has(admin, scDesk) {
		t.Fatal("a deleted shortcut was recreated")
	}
	// the domain administrator: shortcuts as soon as the membership is known
	known[domain], admins[domain] = true, true
	adminCache = map[string]adminInfo{}
	syncShortcuts(true)
	if !has(domain, scMenu) || !has(domain, scDesk) {
		t.Fatalf("domain admin: %v", files)
	}
	// not the main agent any more: the desktop shortcuts go, also of a user who is not logged on
	logged = []string{admin}
	syncShortcuts(false)
	if has(domain, scDesk) || !has(domain, scMenu) || !has(admin, scMenu) {
		t.Fatalf("after main: %v", files)
	}
	// removed from the administrators: the shortcut goes
	admins[admin] = false
	adminCache = map[string]adminInfo{}
	syncShortcuts(false)
	if has(admin, scMenu) {
		t.Fatalf("not admin: %v", files)
	}
	// uninstall: everything, also for users who are not logged on
	files[common] = "again"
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

func TestExpandUserPath(t *testing.T) {
	vars := map[string]string{"USERPROFILE": `C:\Users\ivan`, "SYSTEMDRIVE": "C:"}
	for in, want := range map[string]string{
		`%USERPROFILE%\Desktop`:               `C:\Users\ivan\Desktop`,
		`%userprofile%\OneDrive\Рабочий стол`: `C:\Users\ivan\OneDrive\Рабочий стол`,
		`%SystemDrive%\Users\ivan`:            `C:\Users\ivan`,
		`D:\Desktops\ivan`:                    `D:\Desktops\ivan`,
		`%USERNAME%\Desktop`:                  "", // not substituted from the environment of the service
		`%USERPROFILE\Desktop`:                "",
	} {
		got, ok := expandUserPath(in, vars)
		if got != want || ok != (want != "") {
			t.Errorf("%q → %q %v", in, got, ok)
		}
	}
	for s, want := range map[string]bool{"S-1-5-21-1-2-3-1001": true, "S-1-5-21-1-2-3-1001_Classes": false,
		"S-1-5-18": false, ".DEFAULT": false, "S-1-12-1-5-6-7-8": true} {
		if userSID(s) != want {
			t.Errorf("userSID(%q)", s)
		}
	}
}

// 1.0.163: сервер (тип «ПК/сервер» из ответа сервера) — общий ярлык
// «Позвать администратора» убирается; на рабочем ПК ставится как раньше.
func TestAssistShortcutServer(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{}
	saved := shortcuts
	savedOff := assistOff.Load()
	defer func() {
		shortcuts, adminCache, commonCleaned = saved, map[string]adminInfo{}, false
		assistOff.Store(savedOff)
	}()
	adminCache, commonCleaned = map[string]adminInfo{}, false
	assistOff.Store(false)

	const admin = "S-1-5-21-1-1001"
	pub := filepath.Join(dir, "public")
	shortcuts = shortcutOps{
		supported:    true,
		users:        func() []string { return []string{admin} },
		folder:       func(sid, kind string) string { return filepath.Join(dir, sid, kind) },
		isAdmin:      func(sid string) (bool, bool) { return true, true },
		common:       func() []string { return nil },
		commonFolder: func(kind string) string { return filepath.Join(pub, kind) },
		exe:          func() (string, error) { return `C:\nm\NetMonitorAgent.exe`, nil },
		create: func(lnk, target, args, desc string) error {
			files[lnk] = target
			return nil
		},
		exists: func(p string) bool { _, ok := files[p]; return ok },
		remove: func(p string) error { delete(files, p); return nil },
		state:  func() string { return filepath.Join(dir, "shortcuts.json") },
	}
	assistDesk := filepath.Join(pub, scAssistDesk, AssistShortcutName)
	assistMenu := filepath.Join(pub, scAssistMenu, AssistShortcutName)

	syncShortcuts(false)
	if _, ok := files[assistDesk]; !ok {
		t.Fatal("на ПК ярлык «Позвать администратора» должен появиться")
	}
	setAssistPC(false) // сервер
	syncShortcuts(false)
	if _, ok := files[assistDesk]; ok {
		t.Fatal("на сервере ярлык с рабочего стола должен уйти")
	}
	if _, ok := files[assistMenu]; ok {
		t.Fatal("на сервере ярлык в меню «Пуск» должен уйти")
	}
	setAssistPC(true) // снова ПК: состояние потеряно — ярлык ставится заново
	syncShortcuts(false)
	if _, ok := files[assistDesk]; !ok {
		t.Fatal("на ПК ярлык должен вернуться")
	}
}
