package admin

import (
	"context"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/updater"
	"github.com/zigorminsk-debug/dashboard-client/internal/version"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

const (
	adminSetupAsset = "ZentrixCSL-Setup.exe"
	adminExeAsset   = "ZentrixCSL.exe"
)

// releaseCheckEvery: how often GitHub is asked for a new release (1.0.38).
// The agents learn the newest version from the replies to their reports
// (Reply.AgentLatest) and update within minutes. Zentrix CSL itself installs
// an update only every UpdateHours, as before.
const releaseCheckEvery = 30 * time.Minute

func (a *App) updateLoop() {
	time.Sleep(20 * time.Second)
	nextInstall := time.Now()
	for {
		a.CheckUpdate()
		a.mu.RLock()
		u := a.update
		s := a.data.Settings
		a.mu.RUnlock()
		if !time.Now().Before(nextInstall) {
			nextInstall = time.Now().Add(time.Duration(s.UpdateHours) * time.Hour)
			if u.Available && s.AutoUpdate && !a.opt.Dev && !updater.IsDev() {
				a.InstallUpdate()
			}
		}
		select {
		case <-a.quit:
			return
		case <-time.After(releaseCheckEvery):
		}
	}
}

// CheckUpdate queries GitHub Releases for a newer version.
func (a *App) CheckUpdate() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rel, err := updater.Latest(ctx)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.update.CheckedAt = time.Now()
	if err != nil {
		a.update.Error = err.Error()
		log.Printf("update check: %v", err)
		return
	}
	a.update.Error = ""
	a.update.Latest = rel.Version()
	a.update.Notes = rel.Body
	a.update.URL = rel.HTMLURL
	a.update.Available = updater.Newer(rel.Version(), version.Version) && !updater.IsDev()
	if a.update.Available && a.update.notified != rel.Version() {
		a.update.notified = rel.Version()
		a.logLocked("info", "", "Доступна новая версия "+rel.Version(), "")
		if a.tray != nil && !a.data.Settings.AutoUpdate {
			a.tray.Notify("Доступно обновление "+rel.Version(), "Откройте меню значка, чтобы установить", winapi.NotifyInfo)
		}
	}
}

// InstallUpdate downloads the new release and restarts the program.
// When Zentrix CSL was installed with setup.exe, the new installer is run
// silently (it keeps settings and restarts the program); a portable copy
// replaces its own executable.
func (a *App) InstallUpdate() {
	a.mu.Lock()
	if a.update.Installing {
		a.mu.Unlock()
		return
	}
	a.update.Installing = true
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.update.Installing = false
		a.mu.Unlock()
	}()
	fail := func(err error) {
		log.Printf("update: %v", err)
		a.mu.Lock()
		a.update.Error = "обновление не установлено: " + err.Error()
		a.logLocked("warning", "", "Ошибка обновления", err.Error())
		a.mu.Unlock()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	rel, err := updater.Latest(ctx)
	if err != nil {
		fail(err)
		return
	}
	if !updater.Newer(rel.Version(), version.Version) {
		return
	}
	exe, _ := os.Executable()
	dir := filepath.Dir(exe)
	_, errUninst := os.Stat(filepath.Join(dir, "unins000.exe"))
	installed := errUninst == nil
	tmp := filepath.Join(os.TempDir(), "Zentrix CSL-update")
	os.MkdirAll(tmp, 0700)

	if installed && rel.Asset(adminSetupAsset) != nil {
		setup := filepath.Join(tmp, adminSetupAsset)
		if err := updater.Download(ctx, rel, adminSetupAsset, setup); err != nil {
			fail(err)
			return
		}
		a.mu.Lock()
		a.logLocked("info", "", "Установка обновления "+rel.Version(), "")
		a.writeUpdateGraceLocked() // снимок «кто на связи» для тишины после перезапуска (grace.go, 1.0.66)
		a.mu.Unlock()
		cmd := exec.Command(setup, "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/SP-", "/NOCANCEL")
		if err := cmd.Start(); err != nil {
			fail(err)
			return
		}
		a.Quit()
		return
	}
	newExe := filepath.Join(dir, "ZentrixCSL.new.exe")
	if err := updater.Download(ctx, rel, adminExeAsset, newExe); err != nil {
		fail(err)
		return
	}
	if err := updater.ReplaceExecutable(newExe); err != nil {
		fail(err)
		return
	}
	a.mu.Lock()
	a.logLocked("info", "", "Обновлено до версии "+rel.Version(), "")
	a.writeUpdateGraceLocked() // снимок «кто на связи» для тишины после перезапуска (grace.go, 1.0.66)
	a.mu.Unlock()
	if err := exec.Command(exe, "--background", "--wait-prev").Start(); err != nil {
		fail(err)
		return
	}
	a.Quit()
}

// agentSetupVersion: the release whose agent installer the install commands
// use — this Zentrix CSL's version; for development and branch test builds
// (0.0.0-dev, 1.0.N.RUN — no such release) the latest release found by the
// update check. Releases contain only files with the version in the name
// (since 1.0.19 there are no copies without it).
func agentSetupVersion(latest string) string {
	if !updater.IsDev() && strings.Count(version.Version, ".") == 2 {
		return version.Version
	}
	return latest
}

// agentSetupName is the agent installer file name, e.g.
// ZentrixCSL-Agent-Setup-1.0.19.exe (до 1.0.193 — NetMonitorAgent-Setup-…;
// релиз публикует файл и под прежним именем).
func agentSetupName(latest string) string {
	if v := agentSetupVersion(latest); v != "" {
		return updater.VersionedName("ZentrixCSL-Agent-Setup.exe", v)
	}
	return "ZentrixCSL-Agent-Setup.exe"
}

// kesExeName — exe-обёртка скрипта исключений антивируса этой версии
// (ZentrixCSL-KES-1.0.261.exe): кнопка «⬇ Скрипт антивируса» в разделе
// «Безопасность» качает её из релиза (запрос владельца: «загружался в
// формате exe и стартовал без проблем» — двойной клик, UAC, готово).
func kesExeName(latest string) string {
	if v := agentSetupVersion(latest); v != "" {
		return updater.VersionedName("ZentrixCSL-KES.exe", v)
	}
	return "ZentrixCSL-KES.exe"
}

// kesExeURL — ссылка на ZentrixCSL-KES-<версия>.exe из релиза.
func kesExeURL(latest string) string {
	v := agentSetupVersion(latest)
	if v == "" {
		return ""
	}
	return "https://github.com/" + version.Repo + "/releases/download/v" + v + "/" + kesExeName(latest)
}

// lightFirst: первый релиз с лёгкой версией агента (1.0.293).
const lightFirst = "1.0.293"

// agentLightSetupName — установщик лёгкой версии агента (только мониторинг):
// ZentrixCSL-Agent-Light-Setup-1.0.293.exe; "" — в релизе этой версии его нет.
func agentLightSetupName(latest string) string {
	v := agentSetupVersion(latest)
	if v == "" || updater.Newer(lightFirst, v) {
		return ""
	}
	return updater.VersionedName("ZentrixCSL-Agent-Light-Setup.exe", v)
}

// agentLightSetupURL — ссылка на установщик лёгкой версии в релизе.
func agentLightSetupURL(latest string) string {
	n := agentLightSetupName(latest)
	if n == "" {
		return ""
	}
	return "https://github.com/" + version.Repo + "/releases/download/v" + agentSetupVersion(latest) + "/" + n
}

// agentSetupURL: the agent installer of the same version as this Zentrix CSL
// (a newer agent is installed by the agent's own auto-update). Without a
// known version (a development build before the first update check) — the
// releases page.
func agentSetupURL(latest string) string {
	v := agentSetupVersion(latest)
	if v == "" {
		return "https://github.com/" + version.Repo + "/releases/latest"
	}
	return "https://github.com/" + version.Repo + "/releases/download/v" + v + "/" + agentSetupName(latest)
}
