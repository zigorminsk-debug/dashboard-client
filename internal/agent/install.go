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
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/updater"
)

// Remote installation of the agent (1.0.31). The administrator picks a
// computer of the client network in Zentrix CSL and types an administrator
// login of that computer once. Zentrix CSL passes it to the main agent of the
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
// Progress goes to Zentrix CSL with every report (Report.Installs).
//
// Batch installation (1.0.40): one command may carry a list of computers
// (InstallTask.Batch) with one login. The installer is taken once, the
// computers wait in a queue («pending») and at most installMax are installed
// at a time; a failure on one computer does not stop the others. The login is
// dropped when the last computer of the batch is done.

// remoteOps: the Windows operations (install_windows.go); a fake in tests.
type remoteOps interface {
	connect(target string, cred report.Credential) error
	copyFile(local, target string) error
	run(ctx context.Context, target string, cred report.Credential, cmdline string, started func()) error
	// runSvc: the same through a temporary service of the remote service
	// manager — when WMI (RPC, dynamic ports) is closed but SMB works (1.0.47)
	runSvc(ctx context.Context, target string, cred report.Credential, cmdline string, started func()) error
	remove(target string)
	disconnect(target string)
}

const (
	remoteSetupName = `ZentrixCSL-Agent-Setup.exe`
	remoteSetupPath = `C:\Windows\Temp\` + remoteSetupName // ADMIN$\Temp
	remoteSvcName   = `NetMonitorAgentRemoteSetup`         // the temporary service of runSvc
	installKeep     = 2 * time.Hour
	installMax      = 3  // installed at a time; the rest wait in the queue
	installQueueMax = 50 // computers queued or being installed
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
	if isIPRange(t) {
		return false // «192.168.1.10-192.168.1.20»: not a computer name
	}
	return installTargetRe.MatchString(t) && !strings.Contains(t, "..")
}

// isIPRange: two addresses joined by «-», typed by hand as a range.
func isIPRange(t string) bool {
	i := strings.Index(t, "-")
	return i > 0 && net.ParseIP(t[:i]) != nil && net.ParseIP(t[i+1:]) != nil
}

// installTargetMsg: why the typed value is not a computer. A network or a
// range typed by hand («указать сеть руками») gets a pointer to the manual
// network field of the scan instead of a bare «недопустимый адрес».
func installTargetMsg(t string) string {
	if strings.Contains(t, "/") {
		return fmt.Sprintf("«%s» — это сеть, а не компьютер: для сканирования укажите её в поле «Сеть вручную» под списком устройств, а здесь — IP-адрес конкретного компьютера из этой сети", t)
	}
	if isIPRange(t) {
		return fmt.Sprintf("«%s» — диапазон адресов так не поддерживается: перечислите компьютеры через запятую (или добавьте сеть в поле «Сеть вручную» под списком устройств)", t)
	}
	return "недопустимый адрес компьютера"
}

type installer struct {
	mu   sync.Mutex
	jobs map[string]*report.InstallState
	sem  chan struct{} // installMax slots (made on first use)
	ops  remoteOps
	// setup returns the path of the verified agent installer (download);
	// light — установщик лёгкой версии (ZentrixCSL-Agent-Light-Setup, 1.0.295)
	setup func(ctx context.Context, light bool) (string, error)
	// localIP: the address of this computer the target reaches (localIPFor)
	localIP func(target string) string
	// linuxKeys: pinned SSH host keys of Linux targets (TOFU, 1.0.197,
	// in memory only — see install_ssh.go)
	linuxMu   sync.Mutex
	linuxKeys map[string]string
}

func newInstaller() *installer {
	if Light { // лёгкая сборка: удалённой установки агентов нет (light_on.go)
		return &installer{jobs: map[string]*report.InstallState{}, linuxKeys: map[string]string{}}
	}
	return &installer{jobs: map[string]*report.InstallState{}, ops: newRemoteOps(), setup: latestSetup, localIP: localIPFor, linuxKeys: map[string]string{}}
}

// relayInfo: what the new agent needs to report through this main agent.
type relayInfo struct {
	port int
	fp   string
	key  string
}

// start validates the command and queues the installations (one computer,
// or the list of a batch) to run in the background.
func (in *installer) start(c report.Command, ri relayInfo) report.CommandResult {
	res := report.CommandResult{ID: c.ID, Action: c.Action, Time: time.Now().UTC()}
	var t report.InstallTask
	if err := json.Unmarshal([]byte(c.Arg), &t); err != nil || (t.ID == "" && len(t.Batch) == 0) {
		res.Output = "Ошибка: неверная команда установки"
		return res
	}
	tasks := t.Batch
	if len(tasks) == 0 {
		tasks = []report.InstallTarget{{ID: t.ID, Target: t.Target}}
	}
	failAll := func(msg string) report.CommandResult {
		for _, x := range tasks {
			if x.ID != "" {
				in.set(x.ID, x.Target, "error", msg, "")
			}
		}
		res.Output = "Ошибка: " + msg
		return res
	}
	switch {
	case len(tasks) > installQueueMax:
		return failAll(fmt.Sprintf("слишком много компьютеров в одной команде (больше %d)", installQueueMax))
	case c.Cred == nil || strings.TrimSpace(c.Cred.User) == "":
		return failAll("не передана учётная запись администратора")
	case strings.ContainsAny(c.Cred.User+c.Cred.Password, "\r\n\x00"):
		return failAll("недопустимые символы в логине или пароле")
	case ri.port <= 0 || ri.fp == "":
		return failAll("этот агент не работает как главный агент (порт для агентов сети не открыт)")
	case ri.key == "":
		return failAll("у главного агента не настроен ключ")
	case !installArgRe.MatchString(ri.key) || !installArgRe.MatchString(ri.fp):
		return failAll("ключ или отпечаток главного агента содержит недопустимые символы")
	}
	in.mu.Lock()
	busy := 0
	for _, j := range in.jobs {
		if j.Stage != "installed" && j.Stage != "error" {
			busy++
		}
	}
	var run []report.InstallTarget
	bad := map[string]string{} // id → почему адрес не годится
	var badOrder, dup []string
	seen := map[string]bool{}
	for _, x := range tasks {
		switch {
		case x.ID == "" || seen[x.ID]:
			continue
		case !validInstallTarget(x.Target):
			if _, ok := bad[x.ID]; !ok {
				badOrder = append(badOrder, x.ID)
			}
			bad[x.ID] = installTargetMsg(x.Target)
		case in.jobs[x.ID] != nil:
			dup = append(dup, x.Target) // the same command delivered again
		default:
			run = append(run, x)
		}
		seen[x.ID] = true
	}
	if busy+len(run) > installQueueMax {
		in.mu.Unlock()
		return failAll(fmt.Sprintf("в очереди главного агента уже %d компьютеров (не больше %d) — повторите, когда они установятся", busy, installQueueMax))
	}
	in.mu.Unlock()
	for _, x := range tasks {
		if m, ok := bad[x.ID]; ok {
			in.set(x.ID, x.Target, "error", m, "")
		}
	}
	if len(run) == 0 {
		if len(dup) > 0 {
			res.OK, res.Output = true, "Установка уже выполняется"
			return res
		}
		if len(badOrder) == 0 {
			res.Output = "Ошибка: неверная команда установки"
			return res
		}
		res.Output = "Ошибка: " + bad[badOrder[0]]
		if len(badOrder) > 1 {
			res.Output += fmt.Sprintf(" (и ещё недопустимых адресов: %d)", len(badOrder)-1)
		}
		return res
	}
	cred := *c.Cred
	c.Cred = nil
	for _, x := range run {
		in.set(x.ID, x.Target, "pending", "", "")
	}
	go in.runBatch(run, cred, ri, t.Light)
	res.OK = true
	what := "агента"
	if t.Light {
		what = "лёгкой версии агента (только мониторинг)"
	}
	if len(run) == 1 {
		res.Output = "Установка " + what + " на " + run[0].Target + " запущена"
	} else {
		res.Output = fmt.Sprintf("Установка %s на %d компьютеров запущена (по %d одновременно)", what, len(run), installMax)
	}
	if len(bad) > 0 {
		res.Output += fmt.Sprintf("; пропущено недопустимых адресов: %d", len(bad))
	}
	return res
}

// slots: the semaphore of the installations running at a time.
func (in *installer) slots() chan struct{} {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.sem == nil {
		in.sem = make(chan struct{}, installMax)
	}
	return in.sem
}

// runBatch takes the installer once and installs on the computers of the
// batch, at most installMax at a time (together with other batches).
func (in *installer) runBatch(tasks []report.InstallTarget, cred report.Credential, ri relayInfo, light bool) {
	defer func() { cred = report.Credential{} }()
	// a panic here must not kill the console process («Failed to fetch» on
	// every request): the stack goes to agent.log, the jobs end with an error
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("Удалённая установка: сбой: %v\n%s", rec, debug.Stack())
			for _, t := range tasks {
				in.failUnlessDone(t.ID, t.Target, "сбой установки — подробности в журнале агента")
			}
		}
	}()
	kind := ""
	if light {
		kind = " (лёгкая версия)"
	}
	log.Printf("Удалённая установка агента%s: компьютеров %d (учётная запись %s)", kind, len(tasks), cred.User)
	for _, t := range tasks {
		in.set(t.ID, t.Target, "download", "", "")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	local, err := in.setup(ctx, light)
	cancel()
	if err != nil {
		for _, t := range tasks {
			msg, hint := "установщик агента не получен: "+err.Error(),
				"Главный агент сам скачивает установщик с GitHub (подпись и контрольная сумма проверяются). Проверьте, что с этого сервера открывается https://github.com."
			in.set(t.ID, t.Target, "error", msg, hint)
		}
		log.Printf("Удалённая установка: установщик не получен: %v", err)
		return
	}
	for _, t := range tasks {
		in.set(t.ID, t.Target, "pending", "", "")
	}
	sem := in.slots()
	var wg sync.WaitGroup
	for _, t := range tasks {
		sem <- struct{}{}
		wg.Add(1)
		go func(t report.InstallTarget) {
			defer func() {
				// in its own goroutine: a panic of one computer must not
				// take the console process down with it
				if rec := recover(); rec != nil {
					log.Printf("Удалённая установка на %s: сбой: %v\n%s", t.Target, rec, debug.Stack())
					in.failUnlessDone(t.ID, t.Target, "сбой установки — подробности в журнале агента")
				}
				<-sem
				wg.Done()
			}()
			in.runOne(t, local, cred, ri)
		}(t)
	}
	wg.Wait()
}

// runOne installs the agent on one computer with the installer already taken.
func (in *installer) runOne(t report.InstallTarget, local string, cred report.Credential, ri relayInfo) {
	log.Printf("Удалённая установка агента на %s (учётная запись %s)", t.Target, cred.User)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	stage := func(s string) { in.set(t.ID, t.Target, s, "", "") }
	failed := func(err error) {
		msg, hint := explainInstall(err, t.Target)
		in.set(t.ID, t.Target, "error", msg, hint)
		log.Printf("Удалённая установка на %s: %s", t.Target, msg)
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
	err := in.ops.run(ctx, t.Target, cred, cmdline, func() { stage("wait") })
	if err != nil && wmiBlocked(err) && ctx.Err() == nil {
		// the file sharing works (the copy is there), WMI is closed: the service manager over SMB
		log.Printf("Удалённая установка на %s: WMI недоступен (%v), запуск через диспетчер служб", t.Target, err)
		stage("start-svc")
		err = in.ops.runSvc(ctx, t.Target, cred, cmdline, func() { stage("wait") })
	}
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

// failUnlessDone: «сбой установки» for a job that has not finished (a panic
// in a goroutine must not overwrite a completed one).
func (in *installer) failUnlessDone(id, target, msg string) {
	in.mu.Lock()
	cur := in.jobs[id]
	in.mu.Unlock()
	if cur == nil || (cur.Stage != "installed" && cur.Stage != "error") {
		in.set(id, target, "error", msg, "")
	}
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

// latestSetup: ZentrixCSL-Agent-Setup of the latest release, verified by the
// release signature and checksum, cached in the agent folder. Releases also
// keep the old names (NetMonitorAgent-Setup-…) as copies for installed
// copies before 1.0.193. light (1.0.295): ZentrixCSL-Agent-Light-Setup —
// лёгкая версия агента (только мониторинг), та же проверка подписи и суммы.
func latestSetup(ctx context.Context, light bool) (string, error) {
	rel, err := updater.Latest(ctx)
	if err != nil {
		return "", err
	}
	name, old := setupAsset(light)
	dir := filepath.Join(Dir(), "install")
	os.MkdirAll(dir, 0700)
	dst := filepath.Join(dir, updater.VersionedName(name, rel.Version()))
	if _, err := os.Stat(dst); err == nil {
		return dst, nil
	}
	for _, pat := range old {
		files, _ := filepath.Glob(filepath.Join(dir, pat))
		for _, o := range files {
			os.Remove(o)
		}
	}
	if err := updater.Download(ctx, rel, name, dst); err != nil {
		if light {
			return "", fmt.Errorf("установщик лёгкой версии: %w", err)
		}
		return "", err
	}
	return dst, nil
}

// setupAsset: имя установщика в релизе (без номера версии) и маски прежних
// скачанных копий этого же установщика (их можно удалить из кэша).
// «ZentrixCSL-Agent-Setup*» не задевает «ZentrixCSL-Agent-Light-Setup*».
func setupAsset(light bool) (string, []string) {
	if light {
		return "ZentrixCSL-Agent-Light-Setup.exe", []string{"ZentrixCSL-Agent-Light-Setup*.exe"}
	}
	return "ZentrixCSL-Agent-Setup.exe", []string{"ZentrixCSL-Agent-Setup*.exe", "NetMonitorAgent-Setup*.exe"}
}

// installErr: a failure with a plain explanation.
type installErr struct {
	msg, hint string
}

func (e *installErr) Error() string { return e.msg }

// wmiBlocked: WMI cannot be reached (RPC: the firewall closes port 135 or the
// dynamic ports) — not a problem of the login.
func wmiBlocked(err error) bool {
	var ie *installErr
	if errors.As(err, &ie) {
		return false
	}
	l := strings.ToLower(err.Error())
	return strings.Contains(l, "0x800706ba") || strings.Contains(l, "rpc server is unavailable") || strings.Contains(l, "сервер rpc недоступен")
}

// wmiFirewallHint: how to open WMI on target. The internal names of the
// rules are the same in every language of Windows (the group name is not).
func wmiFirewallHint(target string) string {
	return "Брандмауэр Windows на " + target + " блокирует WMI и удалённое управление службами. На том компьютере от имени администратора выполните в PowerShell: " +
		"Enable-NetFirewallRule -Name WMI-WINMGMT-In-TCP,WMI-RPCSS-In-TCP,WMI-ASYNC-In-TCP " +
		"(или включите в «Брандмауэр Защитника Windows → Дополнительные параметры → Правила для входящих подключений» группу «Инструментарий управления Windows (WMI)»; в домене — групповой политикой). " +
		"Должен быть открыт и «Общий доступ к файлам и принтерам (SMB-входящий трафик)». После установки правила WMI можно снова выключить."
}

// smbProbeFns: injection points of probeSMBVerdict (tests substitute their own).
type smbProbeFns struct {
	dial   func(host, port string, ms int) error
	lookup func(host string) (net.IP, error)
	ping   func(ip net.IP, ms int) error
}

// probeSMBVerdict: pre-flight diagnosis of the remote install target before
// the SMB login (probeSMB in install_windows.go runs the real probes) — the
// administrator sees the exact reason instead of one combined «недоступен или
// закрыт порт 445». Port 445 open (or 139 — NetBIOS, for old machines) means
// SMB is reachable: go on to the login, further errors come from smbError.
// Otherwise ping distinguishes a switched-off computer from a closed
// «Общий доступ к файлам и принтерам». When the name does not resolve the
// probe is skipped: Windows can still resolve it for SMB, and the old
// smbError message applies.
func probeSMBVerdict(target, host string, f smbProbeFns) *installErr {
	if f.dial(host, "445", 4000) == nil || f.dial(host, "139", 2000) == nil {
		return nil
	}
	ip, err := f.lookup(host)
	if err != nil || ip == nil {
		return nil
	}
	if f.ping(ip, 2000) != nil {
		return &installErr{
			"компьютер " + target + " не отвечает на ping с главного агента — он выключен или недоступен",
			"Проверьте, что компьютер включён и виден с главного агента: запустите на нём ping " + host + ". Если компьютер в другом сегменте сети — нужна маршрутизация или VPN.",
		}
	}
	return &installErr{
		"компьютер " + target + " отвечает на ping, но закрыт порт 445 (общий доступ к файлам)",
		"На компьютере должен быть включён «Общий доступ к файлам и принтерам» и разрешено правило брандмауэра «Общий доступ к файлам и принтерам (SMB-входящий трафик)» для текущего профиля сети. Проверьте также, что запущена служба «Сервер», и сторонний антивирус.",
	}
}

// explainInstall: the message and the advice for the administrator.
func explainInstall(err error, target string) (string, string) {
	if err == nil {
		return "сбой установки без описания ошибки", ""
	}
	var ie *installErr
	// errors.As also matches a typed nil (*installErr)(nil) — dereferencing
	// it (ie.msg below, or err.Error() after) panics: 1.0.122 returned one
	// from probeSMB on a successful probe
	if errors.As(err, &ie) {
		if ie != nil {
			return ie.msg, ie.hint
		}
		return "сбой установки без описания ошибки", ""
	}
	s := err.Error()
	l := strings.ToLower(s)
	switch {
	case strings.Contains(l, "0x800706ba") || strings.Contains(l, "rpc server is unavailable") || strings.Contains(l, "сервер rpc недоступен"):
		return "компьютер " + target + " не отвечает по WMI (RPC)", wmiFirewallHint(target)
	case strings.Contains(l, "0x80070005") || strings.Contains(l, "access is denied") || strings.Contains(l, "отказано в доступе"):
		return "нет прав администратора на " + target,
			"Нужна учётная запись администратора этого компьютера (например, администратор домена). Для локальной учётной записи, кроме встроенной «Администратор», Windows по сети отбирает права (UAC): используйте доменную учётную запись или встроенного администратора."
	case strings.Contains(l, "0x80041003"):
		return "нет прав на WMI " + target, "Учётной записи не хватает прав на удалённый WMI: используйте администратора домена."
	}
	return s, ""
}

func base64Std(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
