package agent

// SSH-установка агента на Linux (1.0.197, действие «install-agent-linux»).
// Тот же поток, что у «install-agent» (Windows), но цель подключается по
// SSH (sshc, пароль root или sudo) и на ней выполняется install-agent.sh из
// релизного архива: скрипт скачивает tar.gz релиза у релея ЭТОГО главного
// агента (интернет на цели не нужен), сверяет SHA-256 с SHA256SUMS.txt и
// запускает install.sh — службу ставит сам. Учётная запись живёт только в
// памяти goroutine (как и для Windows); ключ SSH-хоста пиннится при первой
// установке (TOFU) и хранится в памяти до перезапуска главного агента.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/sshc"
	"github.com/zigorminsk-debug/dashboard-client/internal/updater"
)

const (
	linuxInstallTimeout = 10 * time.Minute
	linuxScriptPath     = "/tmp/netmonitor-install.sh"
	linuxRelayPrefix    = updater.RelayAssetPath // путь файлов релиза у релея
	linuxSSHTimeout     = 15 * time.Second
)

// startLinux queues SSH installs of the agent on Linux servers
// (action «install-agent-linux», InstallTask as in installer.start).
func (in *installer) startLinux(c report.Command, ri relayInfo) report.CommandResult {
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
		return failAll(fmt.Sprintf("слишком много серверов в одной команде (больше %d)", installQueueMax))
	case c.Cred == nil || strings.TrimSpace(c.Cred.User) == "":
		return failAll("не передана учётная запись (root или sudo)")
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
	bad := map[string]string{}
	var badOrder, dup []string
	seen := map[string]bool{}
	for _, x := range tasks {
		switch {
		case x.ID == "" || seen[x.ID]:
			continue
		case !validLinuxTarget(x.Target):
			if _, ok := bad[x.ID]; !ok {
				badOrder = append(badOrder, x.ID)
			}
			bad[x.ID] = "адрес должен быть IP-адресом или именем сервера, можно с портом SSH (имя:22)"
		case in.jobs[x.ID] != nil:
			dup = append(dup, x.Target) // the same command delivered again
		default:
			run = append(run, x)
		}
		seen[x.ID] = true
	}
	if busy+len(run) > installQueueMax {
		in.mu.Unlock()
		return failAll(fmt.Sprintf("в очереди главного агента уже %d серверов (не больше %d) — повторите, когда они установятся", busy, installQueueMax))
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
	go in.runBatchLinux(run, cred, ri)
	res.OK = true
	if len(run) == 1 {
		res.Output = "Установка агента на " + run[0].Target + " по SSH запущена"
	} else {
		res.Output = fmt.Sprintf("Установка агента на %d серверов по SSH запущена (по %d одновременно)", len(run), installMax)
	}
	if len(bad) > 0 {
		res.Output += fmt.Sprintf("; пропущено недопустимых адресов: %d", len(bad))
	}
	return res
}

// validLinuxTarget: an IP address or a server name, optionally with the SSH
// port (name:2222).
func validLinuxTarget(t string) bool {
	host, port := t, ""
	if h, p, err := net.SplitHostPort(t); err == nil {
		host, port = h, p
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	return validInstallTarget(host)
}

// runBatchLinux takes the release data once and installs on the servers,
// at most installMax at a time (the semaphore is shared with Windows installs).
func (in *installer) runBatchLinux(tasks []report.InstallTarget, cred report.Credential, ri relayInfo) {
	defer func() { cred = report.Credential{} }()
	// a panic here must not kill the console process: the stack goes to
	// agent.log, the jobs end with an error (as in runBatch)
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("SSH-установка: сбой: %v\n%s", rec, debug.Stack())
			for _, t := range tasks {
				in.failUnlessDone(t.ID, t.Target, "сбой установки — подробности в журнале агента")
			}
		}
	}()
	log.Printf("SSH-установка агента: серверов %d (учётная запись %s)", len(tasks), cred.User)
	for _, t := range tasks {
		in.set(t.ID, t.Target, "download", "", "")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	rel, err := updater.Latest(ctx)
	cancel()
	if err != nil {
		for _, t := range tasks {
			in.set(t.ID, t.Target, "error", "релиз не получен: "+err.Error(),
				"Главный агент сам скачивает данные релиза с GitHub (подпись и контрольные суммы проверяются скриптом установки). Проверьте, что с этого сервера открывается https://github.com.")
		}
		log.Printf("SSH-установка: релиз не получен: %v", err)
		return
	}
	ver := rel.Version()
	if !installArgRe.MatchString(ver) {
		for _, t := range tasks {
			in.set(t.ID, t.Target, "error", "неожиданный номер версии релиза: "+ver, "")
		}
		log.Printf("SSH-установка: неожиданная версия релиза: %q", ver)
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
				// in its own goroutine: a panic of one server must not
				// take the console process down with it
				if rec := recover(); rec != nil {
					log.Printf("SSH-установка на %s: сбой: %v\n%s", t.Target, rec, debug.Stack())
					in.failUnlessDone(t.ID, t.Target, "сбой установки — подробности в журнале агента")
				}
				<-sem
				wg.Done()
			}()
			in.runOneLinux(t, ver, cred, ri)
		}(t)
	}
	wg.Wait()
}

// runOneLinux installs the agent on one Linux server over SSH.
func (in *installer) runOneLinux(t report.InstallTarget, ver string, cred report.Credential, ri relayInfo) {
	log.Printf("SSH-установка агента на %s (учётная запись %s)", t.Target, cred.User)
	ctx, cancel := context.WithTimeout(context.Background(), linuxInstallTimeout)
	defer cancel()
	stage := func(s string) { in.set(t.ID, t.Target, s, "", "") }
	failed := func(err error) {
		msg, hint := explainLinuxInstall(err)
		in.set(t.ID, t.Target, "error", msg, hint)
		log.Printf("SSH-установка на %s: %s", t.Target, msg)
	}
	srvIP := in.localIP(t.Target)
	if srvIP == "" {
		failed(errors.New("не найден адрес этого сервера, видимый с сервера " + t.Target))
		return
	}
	host, port := t.Target, "22"
	if h, p, err := net.SplitHostPort(t.Target); err == nil {
		host, port = h, p
	}
	addr := net.JoinHostPort(host, port)
	stage("copy")
	cl, err := sshc.Dial(ctx, addr, sshc.Config{
		User:     cred.User,
		Password: cred.Password,
		HostKey:  in.linuxKey(t.Target), // TOFU: empty accepts and pins below
		Timeout:  linuxSSHTimeout,
	})
	if err != nil {
		if hke, ok := err.(*sshc.HostKeyError); ok {
			// the pinned key does not match: forget it, the next attempt
			// (a human decision) pins again
			in.delLinuxKey(t.Target)
			log.Printf("SSH-установка на %s: ключ хоста изменился (%s → %s), сохранённый ключ сброшен", t.Target, hke.Want, hke.Got)
		}
		failed(err)
		return
	}
	defer cl.Close()
	in.setLinuxKey(t.Target, cl.HostKey)
	// install-agent.sh travels with the release archive; the main agent
	// carries an identical copy (the test keeps it in sync) — on the target
	// it downloads the archive from this main agent's relay.
	write := "umask 077 && base64 -d > " + linuxScriptPath + " <<'NMEOF'\n" +
		base64Std([]byte(installAgentScript)) + "\nNMEOF\nchmod +x " + linuxScriptPath
	if err := in.runChecked(ctx, cl, write); err != nil {
		failed(fmt.Errorf("не удалось записать скрипт установки: %w", err))
		return
	}
	stage("start")
	asset := "ZentrixCSL-Agent-linux-{arch}-" + ver + ".tar.gz"
	base := "https://" + net.JoinHostPort(srvIP, strconv.Itoa(ri.port))
	cmd := fmt.Sprintf("%s --server %s --key %s --fp %s --from %s --asset-prefix %s --file %s",
		linuxScriptPath, base, ri.key, ri.fp, base, linuxRelayPrefix, asset)
	out, err := cl.Run(ctx, cmd)
	if err != nil {
		failed(linuxOutErr(err, out))
		return
	}
	log.Printf("SSH-установка на %s: скрипт отработал: %s", t.Target, lastLine(out))
	if err := in.runChecked(ctx, cl, "rm -f "+linuxScriptPath); err != nil {
		log.Printf("SSH-установка на %s: не удалён временный скрипт: %v", t.Target, err)
	}
	stage("installed")
	log.Printf("SSH-установка на %s: агент установлен, ждём первый отчёт", t.Target)
}

// runChecked runs a command over SSH and turns a non-zero exit (or an SSH
// failure) into an error that carries the last line of the output.
func (in *installer) runChecked(ctx context.Context, cl *sshc.Client, cmd string) error {
	out, err := cl.Run(ctx, cmd)
	if err != nil {
		return linuxOutErr(err, out)
	}
	return nil
}

// linuxOutErr appends the last line of the remote output to the error —
// the install script and the shell print their failures to stderr.
func linuxOutErr(err error, out []byte) error {
	line := lastLine(out)
	if line == "" {
		return err
	}
	return fmt.Errorf("%s: %s", err.Error(), line)
}

func lastLine(out []byte) string {
	s := strings.TrimRight(strings.ReplaceAll(string(out), "\r", ""), " \n\t")
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

// explainLinuxInstall maps an SSH install failure to a plain message and a hint.
func explainLinuxInstall(err error) (string, string) {
	if err == nil {
		return "сбой установки без описания ошибки", ""
	}
	var hke *sshc.HostKeyError
	if errors.As(err, &hke) {
		return "ключ SSH-хоста " + hke.Got + " не совпал с сохранённым (" + hke.Want + ") — возможна подмена сервера",
			"Сохранённый ключ сброшен. Если сервер переустанавливали или у него сменился SSH-ключ — проверьте, что это тот же сервер, и повторите установку: новый ключ будет принят как первый."
	}
	if errors.Is(err, sshc.AuthError) {
		return "SSH-сервер отклонил логин или пароль",
			"Нужен root или пользователь с sudo. Проверьте пароль и что на сервере разрешён вход по паролю (PasswordAuthentication yes в /etc/ssh/sshd_config)."
	}
	var ee *sshc.ExitError
	if errors.As(err, &ee) {
		return err.Error(),
			"Подробности — в журнале главного агента (agent.log) и в выводе скрипта на сервере."
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "истекло время установки (10 минут)",
			"Проверьте доступность сервера по порту SSH (22) и что с него открывается адрес главного агента по HTTPS."
	}
	s := err.Error()
	l := strings.ToLower(s)
	switch {
	case strings.Contains(l, "connection refused") || strings.Contains(l, "connection reset"):
		return "SSH-сервер не принял соединение",
			"Проверьте, что на целевом сервере работает sshd и открыт порт 22 (если указан другой порт — адрес вида имя:порт)."
	case strings.Contains(l, "no such host") || strings.Contains(l, "i/o timeout") || strings.Contains(l, "unreachable"):
		return "не удалось связаться с сервером по SSH",
			"Проверьте имя или адрес и сеть между главным агентом и сервером (порт 22)."
	}
	return s, ""
}

// linuxKey / setLinuxKey / delLinuxKey: the pinned SSH host key of a target
// (TOFU, in memory only — after the main agent restarts the first install
// pins it again).
func (in *installer) linuxKey(target string) string {
	in.linuxMu.Lock()
	defer in.linuxMu.Unlock()
	return in.linuxKeys[target]
}

func (in *installer) setLinuxKey(target, fp string) {
	if fp == "" {
		return
	}
	in.linuxMu.Lock()
	defer in.linuxMu.Unlock()
	in.linuxKeys[target] = fp
}

func (in *installer) delLinuxKey(target string) {
	in.linuxMu.Lock()
	defer in.linuxMu.Unlock()
	delete(in.linuxKeys, target)
}
