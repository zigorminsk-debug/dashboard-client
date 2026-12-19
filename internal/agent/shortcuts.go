package agent

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

// Shortcuts of the local console (console.go). Agents update themselves by
// replacing the executable (selfUpdate) — the installer does not run — so the
// service keeps the shortcuts itself (1.0.44). They are for administrators
// only: the console is a tool of the administrator, ordinary users of the
// computer must not see it. The shortcuts therefore go to the personal folders
// of the logged-on users that are members of the local Administrators group
// (also through domain groups, winapi.IsLocalAdmin), not to the common ones:
//
//   - Start menu → Programs: «Zentrix CSL Agent — локальная консоль» on every agent;
//   - Desktop: the same on a main agent only (the computer the administrator
//     works on at the client); removed when the agent stops being the main one.
//
// An ACL on a common shortcut would not do: with UAC the Explorer of an
// administrator runs with a filtered token (Administrators is deny-only) and
// would not see a shortcut readable by administrators only either.
//
// Every shortcut is created once per user and remembered in shortcuts.json: a
// shortcut the administrator deleted is not put back. It is removed when the
// user stops being an administrator, the desktop one also when the agent stops
// being the main one, all of them on «uninstall».

// ConsoleShortcutName: the file name of the shortcuts.
const ConsoleShortcutName = "Zentrix CSL Agent — локальная консоль.lnk"

// AssistShortcutName: the common shortcut «Позвать администратора»
// (assist.go, 1.0.49) — on the public desktop and in the common start menu,
// for every user of the computer.
const AssistShortcutName = "Позвать администратора.lnk"

const (
	consoleShortcutDesc = "Связь с Zentrix CSL, настройки агента, агенты сети за главным агентом"
	assistShortcutDesc  = "Вызвать администратора: сообщение и снимок экрана уйдут в Zentrix CSL"
)

// The kinds of shortcuts (the folders of a user, shortcutOps.folder).
const (
	scMenu = "Programs"
	scDesk = "Desktop"
)

// The kinds of the common assist shortcut (shortcutOps.commonFolder).
const (
	scAssistMenu = "assist-menu"
	scAssistDesk = "assist-desk"
)

// shortcutOps: the system calls (replaced in tests).
type shortcutOps struct {
	supported    bool
	users        func() []string                      // SIDs of the logged-on users (loaded profiles)
	folder       func(sid, kind string) string        // the personal folder of a user, "" when unknown
	isAdmin      func(sid string) (admin, known bool) // a member of the local Administrators group
	common       func() []string                      // shortcuts for all users left by the 1.0.43 installer
	commonFolder func(kind string) string             // the common Desktop / Programs of all users
	exe          func() (string, error)
	create       func(lnk, target, args, desc string) error
	exists       func(string) bool
	remove       func(string) error
	state        func() string // the file with the created shortcuts
}

var shortcuts = shortcutOps{
	supported:    shortcutsSupported,
	users:        shortcutUsers,
	folder:       shortcutFolder,
	isAdmin:      winapi.IsLocalAdmin,
	common:       commonShortcuts,
	commonFolder: commonShortcutFolder,
	exe:          os.Executable,
	create:       createShortcut,
	exists:       func(p string) bool { _, err := os.Stat(p); return err == nil },
	remove:       os.Remove,
	state:        func() string { return filepath.Join(Dir(), "shortcuts.json") },
}

var (
	shortcutMu    sync.Mutex
	adminCache    = map[string]adminInfo{} // SID → membership, rechecked every 30 minutes
	commonCleaned bool
	// assistOff: сервер сообщил, что агент работает на сервере, а не на ПК
	// (1.0.163): ярлык «Позвать администратора» там не нужен — убираем и не
	// ставим. Старый сервер поле не шлёт — false, поведение как раньше.
	assistOff atomic.Bool
)

type adminInfo struct {
	admin, known bool
	at           time.Time
}

// shortcutLoop keeps the shortcuts while the service runs: a user who logs on
// gets them within a minute, main tells whether the agent is the main one.
func shortcutLoop(stop <-chan struct{}, main *atomic.Bool) {
	if !shortcuts.supported {
		return
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		syncShortcuts(main.Load())
		select {
		case <-stop:
			return
		case <-t.C:
		}
	}
}

func loadShortcutState(path string) map[string]string {
	st := map[string]string{}
	if b, err := os.ReadFile(path); err == nil {
		json.Unmarshal(b, &st)
	}
	return st
}

func saveShortcutState(path string, st map[string]string) {
	if len(st) == 0 {
		os.Remove(path)
		return
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	os.MkdirAll(filepath.Dir(path), 0o700)
	writeFileAtomic(path, b, 0o600)
}

func (o shortcutOps) admin(sid string) (bool, bool) {
	if c, ok := adminCache[sid]; ok && time.Since(c.at) < 30*time.Minute {
		return c.admin, c.known
	}
	a, k := o.isAdmin(sid)
	adminCache[sid] = adminInfo{a, k, time.Now()}
	return a, k
}

// setAssistPC: сервер сообщил тип компьютера («ПК или сервер», 1.0.163).
// На серверах ярлык «Позвать администратора» не нужен: assistOff, и
// ближайшая синхронизация (не реже раза в минуту) убирает его. Старый сервер
// поле не шлёт — вызова нет, флаг не меняется.
func setAssistPC(pc bool) {
	was := assistOff.Load()
	assistOff.Store(!pc)
	if !pc && !was {
		log.Printf("Агент на сервере: ярлык «Позвать администратора» будет убран — он нужен только на рабочих ПК")
	}
}

// syncShortcuts creates the missing shortcuts of the logged-on administrators
// and removes the ones that must not be there any more.
func syncShortcuts(main bool) {
	o := shortcuts
	if !o.supported {
		return
	}
	shortcutMu.Lock()
	defer shortcutMu.Unlock()
	if !commonCleaned { // 1.0.43: the installer put the shortcut into the menu of all users
		commonCleaned = true
		for _, p := range o.common() {
			if o.exists(p) && o.remove(p) == nil {
				log.Printf("Убран общий ярлык локальной консоли (теперь ярлыки только у администраторов): %s", p)
			}
		}
	}
	exe, err := o.exe()
	if err != nil {
		return
	}
	statePath := o.state()
	st := loadShortcutState(statePath)
	changed := false
	drop := func(key, why string) {
		if p := st[key]; p != "" && o.exists(p) && o.remove(p) == nil {
			log.Printf("Ярлык локальной консоли убран (%s): %s", why, p)
		}
		delete(st, key)
		changed = true
	}
	logged := map[string]bool{}
	for _, sid := range o.users() {
		logged[sid] = true
		admin, known := o.admin(sid)
		if !known {
			continue // no domain controller etc.: decide later
		}
		for _, kind := range []string{scMenu, scDesk} {
			key := sid + "|" + kind
			_, done := st[key]
			want := admin && (kind == scMenu || main)
			switch {
			case want && !done:
				dir := o.folder(sid, kind)
				if dir == "" {
					continue
				}
				lnk := filepath.Join(dir, ConsoleShortcutName)
				if !o.exists(lnk) {
					if err := o.create(lnk, exe, "console", consoleShortcutDesc); err != nil {
						log.Printf("Ярлык локальной консоли не создан (%s): %v", lnk, err)
						continue
					}
					log.Printf("Создан ярлык локальной консоли: %s", lnk)
				}
				st[key] = lnk
				changed = true
			case !want && done && !admin:
				drop(key, "пользователь не администратор")
			case !want && done:
				drop(key, "агент больше не главный")
			}
		}
	}
	// users who are not logged on: the desktop shortcuts of an agent that is
	// not the main one any more (the rest is decided when they log on)
	if !main {
		for key := range st {
			if sid, kind, _ := strings.Cut(key, "|"); kind == scDesk && !logged[sid] {
				drop(key, "агент больше не главный")
			}
		}
	}
	// «Позвать администратора» (1.0.49, assist.go): общий ярлык для всех
	// пользователей — на общем рабочем столе и в общем меню «Пуск».
	// Создаётся один раз: удалённый ярлык не восстанавливается. На серверах
	// (тип от сервера, 1.0.163) ярлык не нужен — assistOff убирает его.
	for _, kind := range []string{scAssistDesk, scAssistMenu} {
		key := "common|" + kind
		if assistOff.Load() {
			p := st[key]
			if p == "" {
				if dir := o.commonFolder(kind); dir != "" {
					p = filepath.Join(dir, AssistShortcutName)
				}
			}
			if p != "" && o.exists(p) && o.remove(p) == nil {
				log.Printf("Ярлык «Позвать администратора» убран (не рабочий ПК): %s", p)
			}
			if st[key] != "" {
				delete(st, key)
				changed = true
			}
			continue
		}
		if _, done := st[key]; done {
			continue
		}
		dir := o.commonFolder(kind)
		if dir == "" {
			continue
		}
		lnk := filepath.Join(dir, AssistShortcutName)
		if !o.exists(lnk) {
			if err := o.create(lnk, exe, "assist", assistShortcutDesc); err != nil {
				log.Printf("Ярлык «Позвать администратора» не создан (%s): %v", lnk, err)
				continue
			}
			log.Printf("Создан ярлык «Позвать администратора»: %s", lnk)
		}
		st[key] = lnk
		changed = true
	}
	if changed {
		saveShortcutState(statePath, st)
	}
}

// RemoveShortcuts: «NetMonitorAgent.exe uninstall» — every shortcut created
// for the administrators, the common «Позвать администратора» and the old
// common ones.
func RemoveShortcuts() {
	o := shortcuts
	if !o.supported {
		return
	}
	shortcutMu.Lock()
	defer shortcutMu.Unlock()
	st := loadShortcutState(o.state())
	paths := o.common()
	for _, p := range st {
		paths = append(paths, p)
	}
	for _, sid := range o.users() { // created by hand or before the state file was written
		for _, kind := range []string{scMenu, scDesk} {
			if dir := o.folder(sid, kind); dir != "" {
				paths = append(paths, filepath.Join(dir, ConsoleShortcutName))
			}
		}
	}
	for _, kind := range []string{scAssistDesk, scAssistMenu} { // created by hand or earlier
		if dir := o.commonFolder(kind); dir != "" {
			paths = append(paths, filepath.Join(dir, AssistShortcutName))
		}
	}
	sort.Strings(paths)
	for _, p := range paths {
		if base := filepath.Base(p); (base == ConsoleShortcutName || base == AssistShortcutName) && o.exists(p) {
			o.remove(p)
		}
	}
	os.Remove(o.state())
}

// userSID: the SIDs of real user accounts among the loaded profiles
// (HKEY_USERS also holds .DEFAULT, the service accounts and *_Classes).
func userSID(s string) bool {
	return (strings.HasPrefix(s, "S-1-5-21-") || strings.HasPrefix(s, "S-1-12-1-")) && !strings.Contains(s, "_")
}

// expandUserPath expands a «User Shell Folders» value (%USERPROFILE%\Desktop)
// with the variables of that user; ok=false when a variable is unknown — the
// service must not substitute its own (SYSTEM) environment for the user's.
func expandUserPath(s string, vars map[string]string) (string, bool) {
	var b strings.Builder
	for {
		i := strings.IndexByte(s, '%')
		if i < 0 {
			b.WriteString(s)
			break
		}
		j := strings.IndexByte(s[i+1:], '%')
		if j < 0 {
			return "", false
		}
		v, ok := vars[strings.ToUpper(s[i+1:i+1+j])]
		if !ok || v == "" {
			return "", false
		}
		b.WriteString(s[:i])
		b.WriteString(v)
		s = s[i+2+j:]
	}
	return b.String(), true
}
