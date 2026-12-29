// Zentrix CSL Agent — runs on client servers as a Windows service and sends
// system health (CPU, memory, disks, S.M.A.R.T., event log, services...) to
// the administrator's Zentrix CSL.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/agent"
	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/version"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

const usage = `Zentrix CSL Agent %s

Использование:
  NetMonitorAgent.exe install   --server АДРЕС --key КЛЮЧ [--fp ОТПЕЧАТОК] [--name ИМЯ] [--interval 60]
                                установить службу и запустить её
  NetMonitorAgent.exe config    [--server ...] [--key ...] [--fp ...] [--name ...] [--interval N] [--autoupdate=true|false]
                                [--commands=true|false]
                                изменить настройки и перезапустить службу
  NetMonitorAgent.exe uninstall удалить службу
  NetMonitorAgent.exe status    состояние службы и настройки
  NetMonitorAgent.exe console   [--port N] [--no-browser]
                                локальная консоль в браузере (только с этого компьютера):
                                связь с Zentrix CSL, настройки и служба агента; на главном
                                агенте — агенты сети, команды им, установка агентов
  NetMonitorAgent.exe test      собрать данные и отправить один отчёт
  NetMonitorAgent.exe check     [--server ...] [--key ...] [--fp ...]
                                быстро проверить связь с Zentrix CSL и объяснить ошибку
                                (код выхода: 0 — связь есть, 3 — нет ответа, 4 — DNS,
                                5 — отпечаток, 6 — ключ, 7 — не Zentrix CSL/протокол)
  NetMonitorAgent.exe collect   вывести собранные данные (JSON)
  NetMonitorAgent.exe run       работать в консоли (отладка)
  NetMonitorAgent.exe update    проверить и установить обновление
  NetMonitorAgent.exe seclog    [--days 7] [--all] [--min warning] [--csv ФАЙЛ]
                                журнал уведомлений безопасности этого сервера
                                (--all — вместе со скрытыми фильтрами; нужны права администратора)
  NetMonitorAgent.exe assist    «Позвать администратора»: ярлык пользователя —
                                открывает страницу заявки (текст + снимок экрана уходят
                                в Zentrix CSL); запускается ярлыком, права администратора не нужны
  NetMonitorAgent.exe help    <sid>  воркер удалённого управления (внутренний; запускает служба
                                в сеансе пользователя — снимок экрана и ввод для «помощь»)

АДРЕС — адрес компьютера администратора, например https://26.10.20.30:8766
(можно указать IP этого компьютера в VPN: Radmin VPN, WireGuard, OpenVPN,
Kerio, Ideco и др.). Ключ и команду установки можно
скопировать в Zentrix CSL: карточка клиента → «Агент».
`

// usageLight: справка лёгкой сборки (1.0.293, agent.Light) — только
// мониторинг: без команд консоли, «Позвать администратора», помощи и
// самообновления.
const usageLight = `Zentrix CSL Agent Light %s — только мониторинг

Использование:
  NetMonitorAgent.exe install   --server АДРЕС --key КЛЮЧ [--fp ОТПЕЧАТОК] [--name ИМЯ] [--interval 60]
                                установить службу и запустить её
  NetMonitorAgent.exe config    [--server ...] [--key ...] [--fp ...] [--name ...] [--interval N]
                                изменить настройки и перезапустить службу
  NetMonitorAgent.exe uninstall удалить службу
  NetMonitorAgent.exe status    состояние службы и настройки
  NetMonitorAgent.exe test      собрать данные и отправить один отчёт
  NetMonitorAgent.exe check     [--server ...] [--key ...] [--fp ...]
                                быстро проверить связь с Zentrix CSL и объяснить ошибку
  NetMonitorAgent.exe collect   вывести собранные данные (JSON)
  NetMonitorAgent.exe run       работать в консоли (отладка)

Лёгкая версия собирает состояние сервера (ЦП, память, диски, S.M.A.R.T., RAID,
температуры, журналы событий, Hyper-V, резервные копии) и отправляет его в
Zentrix CSL. Удалённых команд, установки программ, удалённой помощи и
самообновления в ней нет: новая версия ставится установщиком
ZentrixCSL-Agent-Light-Setup поверх прежней (настройки сохраняются).
`

func usageText() string {
	if agent.Light {
		return usageLight
	}
	return usage
}

// lightOff: команда есть только в полной сборке — лёгкая объясняет и выходит.
func lightOff(cmd string) {
	fmt.Printf("Команда «%s» есть только в полной версии агента. Это лёгкая версия (только мониторинг).\n", cmd)
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Printf(usageText(), version.Version)
		printStatus()
		if winapi.Supported {
			fmt.Print("\nНажмите Enter для выхода…")
			bufio.NewReader(os.Stdin).ReadString('\n')
		}
		return
	}
	cmd := os.Args[1]
	args := os.Args[2:]
	switch cmd {
	case "service":
		if runtime.GOOS != "windows" {
			fmt.Println("На Linux службой управляет systemd: установите её командой «NetMonitorAgent install»,")
			fmt.Println("состояние — systemctl status netmonitor-agent; для отладки в консоли — «NetMonitorAgent run».")
			os.Exit(1)
		}
		dd := agent.SecureDataDir() // before the log file is opened (A-12)
		agent.SetupLog(false)
		agent.LogDataDir(dd)
		err := winapi.RunService(agent.ServiceName, func(stop <-chan struct{}) {
			if err := agent.Run(stop); err == agent.ErrRestart {
				// Exit without reporting STOPPED: the service control manager
				// restarts us (recovery actions) with the new executable.
				os.Exit(3)
			} else if err != nil {
				log.Printf("Ошибка: %v", err)
			}
		})
		if err != nil {
			log.Printf("Служба: %v", err)
			os.Exit(1)
		}
	case "run":
		dd := agent.SecureDataDir()
		agent.SetupLog(true)
		agent.LogDataDir(dd)
		stop := make(chan struct{})
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		go func() { <-sig; close(stop) }()
		if err := agent.Run(stop); err != nil && err != agent.ErrRestart {
			log.Fatal(err)
		}
	case "install", "config":
		needAdmin(cmd, args)
		if dd := agent.SecureDataDir(); dd != nil {
			if dd.Err != "" {
				fmt.Println("ВНИМАНИЕ:", dd.Err)
			} else {
				fmt.Println("Права на папку", agent.Dir(), "исправлены: доступ только у SYSTEM и администраторов.")
			}
			for _, f := range dd.Foreign {
				fmt.Println("ВНИМАНИЕ: в папке агента найден чужой объект:", f)
			}
		}
		cfg, err := agent.LoadConfig()
		check(err)
		applyFlags(cmd, cfg, args)
		check(cfg.Save())
		agent.EnsureIdentity() // before the service starts (see identity.go)
		exe, _ := os.Executable()
		if runtime.GOOS != "windows" {
			// Linux (1.0.192): systemd вместо SCM. config — просто сохранить
			// настройки; install/uninstall — unit-файл и enable --now.
			if cmd == "install" {
				check(agent.InstallServiceLinux(exe))
				fmt.Println("Служба systemd установлена и запущена (netmonitor-agent.service).")
			} else if cmd == "config" && agent.ServiceRunningLinux() {
				fmt.Println("Настройки сохранены; перезапуск службы не требуется — параметры читаются при каждом отчёте.")
			}
			if cfg.Server == "" || cfg.Key == "" {
				fmt.Println("ВНИМАНИЕ: не указан адрес сервера или ключ — служба не сможет отправлять данные.")
			}
			return
		}
		if cmd == "install" {
			check(winapi.InstallService(agent.ServiceName, "Zentrix CSL Agent",
				"Отправляет состояние сервера (ЦП, память, диски, S.M.A.R.T., журналы событий) администратору Zentrix CSL.",
				`"`+exe+`" service`))
			fmt.Println("Служба установлена.")
		} else {
			winapi.StopService(agent.ServiceName)
		}
		if cfg.Server == "" || cfg.Key == "" {
			fmt.Println("ВНИМАНИЕ: не указан адрес сервера или ключ — служба не сможет отправлять данные.")
		}
		if err := winapi.StartService(agent.ServiceName); err != nil {
			fmt.Println("Не удалось запустить службу:", err)
		} else {
			fmt.Println("Служба запущена.")
		}
	case "uninstall":
		needAdmin(cmd, args)
		if runtime.GOOS != "windows" {
			if err := agent.RemoveServiceLinux(); err != nil {
				fmt.Println(err)
			} else {
				fmt.Println("Служба systemd удалена.")
			}
			return
		}
		agent.RemoveShortcuts()
		if err := winapi.RemoveService(agent.ServiceName); err != nil {
			fmt.Println(err)
		} else {
			fmt.Println("Служба удалена.")
		}
	case "status":
		printStatus()
	case "collect":
		col := agent.NewCollector(make(chan struct{}))
		time.Sleep(2 * time.Second)
		r := col.Collect(time.Minute, "")
		b, err := json.MarshalIndent(r, "", "  ")
		check(err)
		fmt.Println(string(b))
	case "test":
		cfg, err := agent.LoadConfig()
		check(err)
		applyFlags("test", cfg, args)
		fmt.Println("Сбор данных…")
		col := agent.NewCollector(make(chan struct{}))
		time.Sleep(2 * time.Second)
		r := col.Collect(time.Minute, cfg.Name)
		fmt.Printf("Отправка на %s…\n", agent.NormalizeServer(cfg.Server))
		reply, err := cfg.Send(r)
		if err != nil {
			_, hint := agent.ExplainSendError(err, agent.NormalizeServer(cfg.Server))
			fmt.Println("Ошибка:", hint)
			os.Exit(1)
		}
		fmt.Printf("Успешно. Сервер принял отчёт (клиент: %s, интервал %d с).\n", orDash(reply.Client), reply.Interval)
	case "check":
		// used by the installer right after installation (agent.iss): one
		// quick partial report — the agent appears in Zentrix CSL at once —
		// and an explanation of what is wrong if it is not delivered
		cfg, err := agent.LoadConfig()
		check(err)
		applyFlags("check", cfg, args)
		cfg.DryRun()
		srv := agent.NormalizeServer(cfg.Server)
		fmt.Printf("Проверка связи с %s…\n", orDash(srv))
		code, hint := agent.CheckLink(cfg)
		agent.SetupLog(false)
		log.Printf("Проверка связи с %s: %s", orDash(srv), hint)
		fmt.Println(hint)
		// the installer shows this exact reason under its advice (agent.iss
		// reads the file in the ANSI code page)
		os.MkdirAll(agent.Dir(), 0o755)
		os.WriteFile(filepath.Join(agent.Dir(), "check.txt"), winapi.ToANSI(srv+": "+hint), 0o644)
		os.Exit(code)
	case "update":
		if agent.Light {
			lightOff(cmd)
			return
		}
		agent.SetupLog(true)
		updated, err := agent.SelfUpdate()
		check(err)
		if updated {
			fmt.Println("Обновлено. Перезапуск службы…")
			winapi.StopService(agent.ServiceName)
			winapi.StartService(agent.ServiceName)
		} else {
			fmt.Println("Установлена последняя версия", version.Version)
		}
	case "console", "ui":
		if agent.Light {
			lightOff(cmd)
			return
		}
		// the local console (agent/console.go): the agent folder and the
		// service need administrator rights
		needAdmin(cmd, args)
		fs := flag.NewFlagSet(cmd, flag.ExitOnError)
		port := fs.Int("port", 0, "порт на 127.0.0.1 (0 — любой свободный)")
		noBrowser := fs.Bool("no-browser", false, "не открывать браузер, только показать адрес")
		fs.Parse(args)
		if *port < 0 || *port > 65535 {
			check(fmt.Errorf("неверный порт %d", *port))
		}
		agent.SetupLog(false)
		stop := make(chan struct{})
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		go func() { <-sig; close(stop) }()
		check(agent.RunConsole(agent.ConsoleOptions{Listen: fmt.Sprintf("127.0.0.1:%d", *port), OpenBrowser: !*noBrowser, Out: os.Stdout}, stop))
	case "seclog", "journal":
		if agent.Light {
			lightOff(cmd)
			return
		}
		printSecLog(args)
	case "assist":
		if agent.Light {
			lightOff(cmd)
			return
		}
		// «Позвать администратора» (assist.go): ярлык пользователя —
		// снимок экрана и страница заявки; никаких прав администратора
		agent.SetupLog(false)
		check(agent.RunAssist(os.Stdout, func(title, text string) {
			winapi.MessageBox(title, text, winapi.MbIconWarning|winapi.MbSetForeground|winapi.MbTopMost)
		}))
	case "help":
		if agent.Light {
			lightOff(cmd)
			return
		}
		// remote support worker (1.0.67, agent/help_worker_windows.go): запускается
		// службой в сеансе пользователя — снимает экран и вводит события
		// мыши/клавиатуры для сессии «помощь». Сид — ид сессии.
		if len(args) < 1 {
			fmt.Fprintln(os.Stderr, "не указан sid сессии помощи")
			os.Exit(2)
		}
		agent.SetupLog(false)
		check(agent.RunHelpWorker(args[0], os.Stdout))
	case "version", "--version", "-v":
		fmt.Println("Zentrix CSL Agent", version.Version, version.Variant)
	default:
		fmt.Printf(usageText(), version.Version)
		os.Exit(2)
	}
}

func applyFlags(cmd string, cfg *agent.Config, args []string) {
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	server := fs.String("server", "", "адрес сервера администратора")
	key := fs.String("key", "", "ключ агента")
	fp := fs.String("fp", "", "SHA-256 отпечаток сертификата сервера")
	name := fs.String("name", "", "отображаемое имя сервера")
	interval := fs.Int("interval", 0, "интервал отчётов, секунд")
	autoUpd := fs.String("autoupdate", "", "true/false")
	cmds := fs.String("commands", "", "разрешить удалённые команды администратора: true/false")
	checksOff := fs.String("checks-off", "", "группы проверок без тревог (выбор в установщике): disks,isp…")
	svcOff := fs.String("svc-off", "", "службы, за которыми не следить (выбор в установщике)")
	fs.Parse(args)
	initSet := false
	fs.Visit(func(f *flag.Flag) { initSet = initSet || f.Name == "checks-off" || f.Name == "svc-off" })
	if initSet {
		cfg.InitChecks = &report.InitChecks{At: time.Now().Unix(), Off: splitList(*checksOff), SvcOff: splitList(*svcOff)}
	}
	if *server != "" {
		newSrv := agent.NormalizeServer(*server)
		if newSrv != cfg.Server && *fp == "" {
			cfg.Fingerprint = "" // new server: trust on first connection
		}
		cfg.Server = newSrv
	}
	if *key != "" {
		cfg.Key = strings.TrimSpace(*key)
	}
	if *fp != "" {
		cfg.Fingerprint = strings.ToLower(strings.ReplaceAll(*fp, ":", ""))
	}
	if *name != "" {
		cfg.Name = *name
	}
	if *interval >= 10 {
		cfg.Interval = *interval
	}
	if *autoUpd != "" {
		cfg.AutoUpdate = *autoUpd == "true" || *autoUpd == "1"
	}
	if *cmds != "" {
		cfg.AllowCommands = (*cmds == "true" || *cmds == "1") && !agent.Light
	}
}

// printSecLog: «NetMonitorAgent.exe seclog» — the local security log
// (agent/seclog.go), newest first.
func printSecLog(args []string) {
	fs := flag.NewFlagSet("seclog", flag.ExitOnError)
	days := fs.Int("days", 7, "за сколько последних дней")
	all := fs.Bool("all", false, "показать и уведомления, скрытые фильтрами")
	minSev := fs.String("min", "", "минимальная важность: warning или critical")
	csvPath := fs.String("csv", "", "сохранить в файл CSV (Excel)")
	fs.Parse(args)
	d := agent.ReadSecLog(*days, *all)
	rank := map[string]int{"info": 0, "warning": 1, "critical": 2}
	min := rank[strings.ToLower(*minSev)]
	var list []report.SecLogEntry
	for _, e := range d.Entries {
		if rank[e.Sev] >= min {
			list = append(list, e)
		}
	}
	if *csvPath != "" {
		var b strings.Builder
		b.WriteString("\ufeffВремя;Важность;Вид;Объект;Скрыто фильтром;Описание\r\n")
		for _, e := range list {
			row := []string{e.Time.Local().Format("02.01.2006 15:04:05"), secSevText(e.Sev), e.Kind, e.Subj, e.Hidden, e.Text}
			for i, v := range row {
				if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
					v = "'" + v // not a formula in Excel
				}
				row[i] = `"` + strings.ReplaceAll(v, `"`, `""`) + `"`
			}
			b.WriteString(strings.Join(row, ";") + "\r\n")
		}
		check(os.WriteFile(*csvPath, []byte(b.String()), 0o644))
		fmt.Printf("Сохранено записей: %d → %s\n", len(list), *csvPath)
		return
	}
	fmt.Printf("Журнал безопасности сервера за %d дн. (хранится %d дн., папка %s)\n", d.Days, d.KeepDays, d.Path)
	if d.Error != "" {
		fmt.Println("Ошибка:", d.Error)
		if strings.Contains(strings.ToLower(d.Error), "denied") || strings.Contains(d.Error, "отказано") {
			fmt.Println("Запустите командную строку от имени администратора: папка агента доступна только администраторам.")
		}
	}
	if len(list) == 0 {
		fmt.Println("Записей нет.")
	}
	for _, e := range list {
		line := fmt.Sprintf("%s  %-8s %s", e.Time.Local().Format("02.01.2006 15:04:05"), secSevText(e.Sev), e.Text)
		if e.Hidden != "" {
			line += "  [скрыто: " + e.Hidden + "]"
		}
		fmt.Println(line)
	}
	if d.Truncated {
		fmt.Println("… показаны не все записи; уменьшите --days или сохраните в CSV.")
	}
	if !*all && d.Hidden > 0 {
		fmt.Printf("Скрыто фильтрами: %d (показать: seclog --all)\n", d.Hidden)
	}
}

func secSevText(s string) string {
	switch s {
	case "critical":
		return "КРИТИЧНО"
	case "warning":
		return "ВАЖНО"
	}
	return "инфо"
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == '|' }) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func needAdmin(cmd string, args []string) {
	if winapi.Supported { // Windows: повышение прав через UAC
		if winapi.IsAdmin() {
			return
		}
		exe, _ := os.Executable()
		q := []string{cmd}
		for _, a := range args {
			q = append(q, `"`+strings.ReplaceAll(a, `"`, `\"`)+`"`)
		}
		fmt.Println("Требуются права администратора — запрос повышения прав…")
		if err := winapi.ShellExecute("runas", exe, strings.Join(q, " "), "", 1); err != nil {
			check(err)
		}
		os.Exit(0)
	}
	// Linux и другие: UAC нет — служебные команды выполняются от root
	if !winapi.IsAdmin() {
		fmt.Printf("Недостаточно прав: выполните sudo NetMonitorAgent %s (и остальные аргументы)\n", cmd)
		os.Exit(1)
	}
}

func printStatus() {
	cfg, err := agent.LoadConfig()
	if runtime.GOOS != "windows" {
		fmt.Println("Служба:   ", agent.ServiceStateLinux())
	} else {
		fmt.Println("Служба:   ", winapi.ServiceState(agent.ServiceName))
	}
	if err != nil && os.IsPermission(err) {
		fmt.Println("Настройки: доступны только администраторам — запустите командную строку от имени администратора")
	}
	if cfg != nil {
		fmt.Println("Сервер:   ", orDash(cfg.Server))
		k := cfg.Key
		if len(k) > 6 {
			k = k[:6] + "…"
		}
		fmt.Println("Ключ:     ", orDash(k))
		fmt.Println("Интервал: ", cfg.Interval, "с")
		fmt.Println("Команды:  ", map[bool]string{true: "разрешены", false: "запрещены"}[cfg.CommandsAllowed()])
		fmt.Println("Данные:   ", agent.Dir())
		id := agent.PeekIdentity()
		fmt.Println("ID:       ", id.MachineID[:12], " UUID платы:", orDash(id.HardwareUUID))
	}
	if l := agent.LoadLink(); l != nil {
		fmt.Println("Агент:    ", l.Version, "запущен", l.Started.Local().Format("02.01.2006 15:04:05"))
		if l.LastOK.IsZero() {
			fmt.Println("Связь:     ни одного отчёта не доставлено с момента запуска")
		} else {
			fmt.Println("Связь:     последний отчёт доставлен", l.LastOK.Local().Format("02.01.2006 15:04:05"))
		}
		if l.LastErr != "" {
			fmt.Printf("Ошибка:    %s (неудачных попыток подряд: %d, последняя %s)\n", l.LastErr, l.Failures, l.LastTry.Local().Format("15:04:05"))
			if l.Hint != "" && l.Hint != l.LastErr {
				fmt.Println("Причина:  ", l.Hint)
			}
			fmt.Println("           Журнал:", filepath.Join(agent.Dir(), "agent.log"))
		}
	}
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "Ошибка:", err)
		os.Exit(1)
	}
}
