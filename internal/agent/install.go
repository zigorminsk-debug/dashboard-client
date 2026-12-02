package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/updater"
)

// Remote installation of the agent (1.0.31). The administrator picks a
// computer of the client network in NetMonitor and types an administrator
// login of that computer once. NetMonitor passes it to the main agent of the
// network in one «install-agent» command over TLS (report.Command.Cred) and
// forgets it. The main agent:
//
//  1. takes the agent installer of the latest release (signature and checksum
//     verified, updater.Download);
//  2. connects to \\target\ADMIN$ with the login (SMB, port 445) and copies the
//     installer to C:\Windows\Temp;
//  3. starts it silently through WMI (Win32_Process.Create) with the address
//     of this main agent, the client key and the fingerprint of its
//     certificate, so the new agent reports through it at once;
//  4. waits for the installer to finish and deletes the copy.
//
// The login lives only in memory of this goroutine: it is not written to the
// config, the log or a command line (PowerShell reads it from stdin).
// Progress goes to NetMonitor with every report (Report.Installs).

// remoteOps: the Windows operations (install_windows.go); a fake in tests.
type remoteOps interface {
	connect(target string, cred report.Credential) error
	copyFile(local, target string) error
	run(ctx context.Context, target string, cred report.Credential, cmdline string, started func()) error
	remove(target string)
	disconnect(target string)
}

const (
	remoteSetupName = `NetMonitorAgent-Setup.exe`
	remoteSetupPath = `C:\Windows\Temp\` + remoteSetupName // ADMIN$\Temp
	installKeep     = 2 * time.Hour
	installMax      = 3 // at a time
)

// installArgRe: the key and the fingerprint go into the command line of the
// installer.
var installArgRe = regexp.MustCompile(`^[A-Za-z0-9_+/=:.-]{1,200}$`)

var installTargetRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$`)

// validInstallTarget: an IP address or a computer name (it goes into a UNC
// path and a PowerShell string).
func validInstallTarget(t string) bool {
	if ip := net.ParseIP(t); ip != nil {
		return ip.To4() != nil
	}
	return installTargetRe.MatchString(t) && !strings.Contains(t, "..")
}

type installer struct {
	mu   sync.Mutex
	jobs map[string]*report.InstallState
	ops  remoteOps
	// setup returns the path of the verified agent installer (download)
	setup func(ctx context.Context) (string, error)
	// localIP: the address of this computer the target reaches (localIPFor)
	localIP func(target string) string
}

func newInstaller() *installer {
	return &installer{jobs: map[string]*report.InstallState{}, ops: newRemoteOps(), setup: latestSetup, localIP: localIPFor}
}

// relayInfo: what the new agent needs to report through this main agent.
type relayInfo struct {
	port int
	fp   string
	key  string
}

// start validates the command and runs the installation in the background.
func (in *installer) start(c report.Command, ri relayInfo) report.CommandResult {
	res := report.CommandResult{ID: c.ID, Action: c.Action, Time: time.Now().UTC()}
	var t report.InstallTask
	if err := json.Unmarshal([]byte(c.Arg), &t); err != nil || t.ID == "" {
		res.Output = "Ошибка: неверная команда установки"
		return res
	}
	fail := func(msg string) report.CommandResult {
		in.set(t.ID, t.Target, "error", msg, "")
		res.Output = "Ошибка: " + msg
		return res
	}
	switch {
	case !validInstallTarget(t.Target):
		return fail("недопустимый адрес компьютера")
	case c.Cred == nil || strings.TrimSpace(c.Cred.User) == "":
		return fail("не передана учётная запись администратора")
	case strings.ContainsAny(c.Cred.User+c.Cred.Password, "\r\n\x00"):
		return fail("недопустимые символы в логине или пароле")
	case ri.port <= 0 || ri.fp == "":
		return fail("этот агент не работает как главный агент (порт для агентов сети не открыт)")
	case ri.key == "":
		return fail("у главного агента не настроен ключ")
	case !installArgRe.MatchString(ri.key) || !installArgRe.MatchString(ri.fp):
		return fail("ключ или отпечаток главного агента содержит недопустимые символы")
	}
	in.mu.Lock()
	running := 0
	for _, j := range in.jobs {
		if j.Stage != "installed" && j.Stage != "error" {
			running++
		}
	}
	if running >= installMax {
		in.mu.Unlock()
		return fail("главный агент уже выполняет несколько установок — повторите позже")
	}
	if j := in.jobs[t.ID]; j != nil {
		in.mu.Unlock()
		res.OK, res.Output = true, "Установка уже выполняется"
		return res
	}
	in.mu.Unlock()
	cred := *c.Cred
	c.Cred = nil
	in.set(t.ID, t.Target, "download", "", "")
	go in.run(t, cred, ri)
	res.OK, res.Output = true, "Установка агента на "+t.Target+" запущена"
	return res
}

func (in *installer) run(t report.InstallTask, cred report.Credential, ri relayInfo) {
	defer func() { cred = report.Credential{} }()
	log.Printf("Удалённая установка агента на %s (учётная запись %s)", t.Target, cred.User)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	stage := func(s string) { in.set(t.ID, t.Target, s, "", "") }
	failed := func(err error) {
		msg, hint := explainInstall(err, t.Target)
		in.set(t.ID, t.Target, "error", msg, hint)
		log.Printf("Удалённая установка на %s: %s", t.Target, msg)
	}
	local, err := in.setup(ctx)
	if err != nil {
		failed(&installErr{"установщик агента не получен: " + err.Error(),
			"Главный агент сам скачивает установщик с GitHub (подпись и контрольная сумма проверяются). Проверьте, что с этого сервера открывается https://github.com."})
		return
	}
	srvIP := in.localIP(t.Target)
	if srvIP == "" {
		failed(errors.New("не найден адрес этого сервера, видимый с компьютера " + t.Target))
		return
	}
	stage("copy")
	if err := in.ops.connect(t.Target, cred); err != nil {
		failed(err)
		return
	}
	defer in.ops.disconnect(t.Target)
	if err := in.ops.copyFile(local, t.Target); err != nil {
		failed(err)
		return
	}
	stage("start")
	cmdline := fmt.Sprintf(`"%s" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SERVER=https://%s:%d /KEY=%s /FP=%s`,
		remoteSetupPath, srvIP, ri.port, ri.key, ri.fp)
	err = in.ops.run(ctx, t.Target, cred, cmdline, func() { stage("wait") })
	in.ops.remove(t.Target)
	if err != nil {
		failed(err)
		return
	}
	stage("installed")
	log.Printf("Удалённая установка на %s: установщик отработал, ждём первый отчёт нового агента", t.Target)
}

func (in *installer) set(id, target, stage, msg, hint string) {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.jobs[id] = &report.InstallState{ID: id, Target: target, Stage: stage, Error: msg, Hint: hint, At: time.Now().UTC()}
}

// attach adds the progress to a report (finished jobs for a while).
func (in *installer) attach(r *report.Report) {
	in.mu.Lock()
	defer in.mu.Unlock()
	for id, j := range in.jobs {
		if (j.Stage == "installed" || j.Stage == "error") && time.Since(j.At) > installKeep {
			delete(in.jobs, id)
			continue
		}
		r.Installs = append(r.Installs, *j)
	}
}

// localIPFor: the address of this computer on the route to target (the new
// agent reports to it). No packet is sent: UDP «connect» only picks the route.
func localIPFor(target string) string {
	c, err := net.DialTimeout("udp4", net.JoinHostPort(target, "445"), 5*time.Second)
	if err != nil {
		return ""
	}
	defer c.Close()
	if a, ok := c.LocalAddr().(*net.UDPAddr); ok && !a.IP.IsLoopback() {
		return a.IP.String()
	}
	return ""
}

// latestSetup: NetMonitorAgent-Setup of the latest release, verified by the
// release signature and checksum, cached in the agent folder.
func latestSetup(ctx context.Context) (string, error) {
	rel, err := updater.Latest(ctx)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(Dir(), "install")
	os.MkdirAll(dir, 0700)
	dst := filepath.Join(dir, updater.VersionedName("NetMonitorAgent-Setup.exe", rel.Version()))
	if _, err := os.Stat(dst); err == nil {
		return dst, nil
	}
	old, _ := filepath.Glob(filepath.Join(dir, "NetMonitorAgent-Setup*.exe"))
	for _, o := range old {
		os.Remove(o)
	}
	if err := updater.Download(ctx, rel, "NetMonitorAgent-Setup.exe", dst); err != nil {
		return "", err
	}
	return dst, nil
}

// installErr: a failure with a plain explanation.
type installErr struct {
	msg, hint string
}

func (e *installErr) Error() string { return e.msg }

// explainInstall: the message and the advice for the administrator.
func explainInstall(err error, target string) (string, string) {
	var ie *installErr
	if errors.As(err, &ie) {
		return ie.msg, ie.hint
	}
	s := err.Error()
	l := strings.ToLower(s)
	switch {
	case strings.Contains(l, "0x800706ba") || strings.Contains(l, "rpc server is unavailable") || strings.Contains(l, "сервер rpc недоступен"):
		return "компьютер " + target + " не отвечает по WMI (RPC)",
			"Брандмауэр Windows на " + target + " блокирует WMI. Включите правило «Инструментарий управления Windows (WMI-входящий трафик)» или выполните на нём: netsh advfirewall firewall set rule group=\"Windows Management Instrumentation (WMI)\" new enable=yes"
	case strings.Contains(l, "0x80070005") || strings.Contains(l, "access is denied") || strings.Contains(l, "отказано в доступе"):
		return "нет прав администратора на " + target,
			"Нужна учётная запись администратора этого компьютера (например, администратор домена). Для локальной учётной записи, кроме встроенной «Администратор», Windows по сети отбирает права (UAC): используйте доменную учётную запись или встроенного администратора."
	case strings.Contains(l, "0x80041003"):
		return "нет прав на WMI " + target, "Учётной записи не хватает прав на удалённый WMI: используйте администратора домена."
	}
	return s, ""
}

func base64Std(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
