package agent

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Remote commands are a fixed whitelist of safe maintenance actions.
// Arbitrary shell commands are deliberately not supported — the exception is
// «ps-as»: a PowerShell script typed by the administrator that runs as the
// account they enter. The login and password travel with the command in
// memory only and are never stored (actions.go queueLocked).

var serviceNameRe = regexp.MustCompile(`^[\pL\pN _\-\.\$@#]{1,256}$`)

// Execute runs one command and returns its result.
func Execute(c report.Command, col *Collector) report.CommandResult {
	res := report.CommandResult{ID: c.ID, Action: c.Action, Time: time.Now().UTC()}
	out, err := execute(c, col)
	res.OK = err == nil
	if err != nil {
		if out != "" {
			out += "\n"
		}
		out += "Ошибка: " + err.Error()
	}
	limit := 4000
	if c.Action == "script-get" { // содержимое скрипта — почти целиком для анализа
		limit = 60000
	}
	if c.Action == "wpi-list" { // опись папки WPI: до 300 программ с sha256 и аргументами (1.0.172)
		limit = 150000
	}
	if len(out) > limit {
		out = out[:limit] + "…"
	}
	res.Output = strings.TrimSpace(out)
	return res
}

// cleanScriptArg: в аргументе script-get из старых отчётов перед путём
// оставались флаги («/d C:\…») — для чтения нужен сам абсолютный путь.
func cleanScriptArg(p string) string {
	p = strings.Trim(strings.TrimSpace(p), `"'`)
	for {
		f, rest, ok := strings.Cut(p, " ")
		if !ok {
			break
		}
		f = strings.TrimSpace(f)
		if len(f) == 0 || len(f) > 4 || (f[0] != '/' && f[0] != '-') {
			break
		}
		p = strings.Trim(strings.TrimSpace(rest), `"'`)
	}
	if strings.HasPrefix(p, `\\`) {
		return p
	}
	if len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return p
	}
	for i := 0; i+2 < len(p); i++ {
		c := p[i]
		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) && p[i+1] == ':' && (p[i+2] == '\\' || p[i+2] == '/') {
			return strings.Trim(strings.TrimSpace(p[i:]), `"'`)
		}
	}
	return p
}

// scriptGet читает скрипт задания планировщика для анализа. Как и весь
// остальной набор команд — фиксированный: только абсолютный путь и только
// расширения скриптов, не произвольные файлы.
func scriptGet(p string) (string, error) {
	p = cleanScriptArg(p)
	if p == "" || !filepath.IsAbs(p) {
		return "", fmt.Errorf("нужен полный путь к скрипту")
	}
	switch strings.ToLower(filepath.Ext(p)) {
	case ".ps1", ".bat", ".cmd", ".vbs", ".js", ".wsf", ".jse", ".py", ".sh", ".hta":
	default:
		return "", fmt.Errorf("файлы с расширением %s не читаются", filepath.Ext(p))
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	if len(b) > 60000 {
		b = b[:60000]
	}
	return string(b), nil
}

// psdiag ищет расположение запущенного скрипта: последние тексты из журнала
// PowerShell (событие 4104, ScriptBlockLogging) — из них извлекаются пути
// файлов; если пути нет, отдаётся начало самого свежего текста.
func psdiag() (string, error) {
	if _, err := exec.LookPath("powershell"); err != nil {
		return "", fmt.Errorf("PowerShell недоступен")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// Каждое сообщение уходит в base64 от UTF-8: PowerShell пишет в консоль
	// в OEM-кодировке (CP866 на русской Windows) — кириллица до панели
	// доходила «◆». base64 (чистый ASCII) переживает любую кодировку канала.
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
		`Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -FilterXPath '*[System[(EventID=4104)]]' -MaxEvents 30 -ErrorAction SilentlyContinue | ForEach-Object { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$_.Message)) } | Select-Object -First 8`)
	out, err := cmd.Output()
	if err != nil && len(out) == 0 {
		return "", err
	}
	return psdiagSummarize(psdiagDecode(out)), nil
}

// psdiagDecode: строки вывода psdiag — base64 от UTF-8 (см. psdiag);
// разбираются обратно. Не-base64 строки служебного вывода (ASCII) остаются
// как есть, не-UTF-8 (OEM-мусор) отбрасываются — «◆» не дойдут до текста.
// \r\n учитывается.
func psdiagDecode(b []byte) string {
	var lines []string
	for _, ln := range strings.Split(string(b), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		if raw, err := base64.StdEncoding.DecodeString(ln); err == nil && utf8.Valid(raw) {
			lines = append(lines, string(raw))
		} else if utf8.ValidString(ln) {
			lines = append(lines, ln)
		}
	}
	return strings.Join(lines, "\n")
}

var psdiagPathRe = regexp.MustCompile(`(?i)[A-Za-z]:[\\/][^"'` + "`" + `\s;|<>,)]+\.(ps1|bat|cmd|vbs|js|wsf|jse|py|hta)`)

// psdiagSummarize: уникальные пути скриптов из текстов 4104 (до 5), иначе —
// начало самого свежего текста (до 300 символов, не рвём многобайтовые).
func psdiagSummarize(s string) string {
	seen := map[string]bool{}
	var paths []string
	for _, m := range psdiagPathRe.FindAllString(s, -1) {
		if !seen[m] {
			seen[m] = true
			paths = append(paths, m)
		}
		if len(paths) >= 5 {
			break
		}
	}
	if len(paths) > 0 {
		return strings.Join(paths, "\n")
	}
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			return trimRunesA(line, 300)
		}
	}
	return ""
}

// avdiag: разбор свежих угроз Defender (за 48 ч) — где именно угроза и
// вылечена ли она: Get-MpThreatDetection/Get-MpThreat дают процесс, ресурс,
// статус лечения и, главное, выполнялась ли угроза (DidThreatExecute); плюс
// тексты скриптов PowerShell 4104 — что вообще выполнялось (как psdiag, но
// все 8 последних с меткой времени и до 2000 знаков каждый — avdiagAssemble).
// Каждая строка уходит в base64 от UTF-8 (см. psdiag); результат собирает
// avdiagAssemble и дописывает в тревогу сервер (admin, avDiagDoneLocked).
func avdiag() (string, error) {
	if _, err := exec.LookPath("powershell"); err != nil {
		return "", fmt.Errorf("PowerShell недоступен")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", avdiagPS)
	out, err := cmd.Output()
	if err != nil && len(out) == 0 {
		return "", err
	}
	return avdiagAssemble(psdiagDecode(out)), nil
}

const avdiagPS = `
$since = (Get-Date).AddHours(-48)
$th = @{}
Get-MpThreat -ErrorAction SilentlyContinue | ForEach-Object { $th["$($_.ThreatID)"] = $_ }
$det = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -gt $since } | Sort-Object InitialDetectionTime -Descending | Select-Object -First 5)
foreach ($d in $det) {
  $t = $th["$($d.ThreatID)"]
  $st = switch ("$($d.ThreatStatusID)") { '0' { 'действий не было' } '1' { 'статус неизвестен' } '2' { 'в карантине' } '3' { 'удалена' } '4' { 'разрешена' } '5' { 'блокирована' } '6' { 'карантин не удался' } '7' { 'удаление не удалось' } default { "статус id$($d.ThreatStatusID)" } }
  $name = if ($t) { $t.ThreatName } else { "угроза id$($d.ThreatID)" }
  $ex = if ($t -and $t.DidThreatExecute) { 'да' } else { 'нет' }
  $heal = if ($d.ActionSuccess) { 'да' } else { 'нет' }
  $when = if ($d.InitialDetectionTime) { $d.InitialDetectionTime.ToString('dd.MM HH:mm') } else { '?' }
  $line = $when + ' · ' + $name + ' · процесс: ' + $d.ProcessName + ' · ресурс: ' + (@($d.Resources) -join '; ') + ' · статус: ' + $st + ' · вылечена: ' + $heal + ' · выполнялась: ' + $ex
  [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($line))
}
Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -FilterXPath '*[System[(EventID=4104)]]' -MaxEvents 30 -ErrorAction SilentlyContinue | ForEach-Object { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($_.TimeCreated.ToString('dd.MM HH:mm') + ' | ' + [string]$_.Message)) } | Select-Object -First 8
`

// avdiagDetRe: строка разбора Defender из avdiagPS («dd.MM HH:mm · …»);
// всё остальное в декодированном выводе — тексты 4104.
var avdiagDetRe = regexp.MustCompile(`^\d{2}\.\d{2} \d{2}:\d{2} · `)

// avdiagTextMax — предел одного текста 4104 в ответе avdiag (было 300),
// avdiagTextsMax — суммарный бюджет блока текстов. Все 8 последних текстов
// идут целиком в журнал команд (страница агента, «Последние команды» — там
// вывод не режется); в тревогу блок «🔍 Разбор угрозы» дополнительно режет
// avDiagDoneLocked (admin/alerts.go).
const (
	avdiagTextMax  = 2000
	avdiagTextsMax = 12000
)

// avdiagAssemble: из декодированного вывода avdiag — строки разбора Defender
// как есть, «Расположение скрипта» (пути из 4104, как psdiag) и все тексты
// 4104 («Текст скрипта (4104): …», до avdiagTextMax знаков каждый) — по метке
// времени «dd.MM HH:mm | …» видно, какой скрипт выполнялся в момент детекта.
// Многострочные сообщения журнала расплющиваются построчно: у продолжений
// своей метки нет. Метка 4104 отделяется « | », чтобы не совпасть с
// avdiagDetRe (строки разбора содержат « · »).
func avdiagAssemble(s string) string {
	var dets, texts []string
	for _, ln := range strings.Split(s, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		if avdiagDetRe.MatchString(ln) {
			dets = append(dets, ln)
		} else {
			texts = append(texts, ln)
		}
	}
	var b strings.Builder
	for _, d := range dets {
		b.WriteString(d)
		b.WriteByte('\n')
	}
	if sum := psdiagSummarize(strings.Join(texts, "\n")); sum != "" && psdiagPathRe.MatchString(sum) {
		b.WriteString("Расположение скрипта: " + strings.ReplaceAll(strings.TrimSpace(sum), "\n", "; ") + "\n")
	}
	budget := avdiagTextsMax
	for _, t := range texts {
		if budget <= 0 {
			b.WriteString("… (тексты 4104 обрезаны, полные — в журнале команд)\n")
			break
		}
		lt := trimRunesA(t, avdiagTextMax)
		budget -= utf8.RuneCountInString(lt)
		b.WriteString("Текст скрипта (4104): " + lt + "\n")
	}
	return strings.TrimSpace(b.String())
}

func execute(c report.Command, col *Collector) (string, error) {
	switch c.Action {
	case "service-restart", "service-start", "service-stop":
		name := strings.TrimSpace(c.Arg)
		if !serviceNameRe.MatchString(name) {
			return "", fmt.Errorf("недопустимое имя службы")
		}
		return serviceAction(strings.TrimPrefix(c.Action, "service-"), name)
	case "spooler-clean": // очистка spool\PRINTERS и перезапуск диспетчера печати (1.0.90)
		return spoolerClean()
	case "rustdesk-install": // скачать MSI и установить молча + конфиг сервера (1.0.90)
		// arg: «url|server|key» — url пуст = официальный MSI с сайта разработчика;
		// постоянный пароль — отдельным полем команды (1.0.110), старые серверы
		// его не шлют
		parts := strings.SplitN(c.Arg, "|", 3)
		var rURL, rSrv, rKey string
		if len(parts) > 0 {
			rURL = parts[0]
		}
		if len(parts) > 1 {
			rSrv = parts[1]
		}
		if len(parts) > 2 {
			rKey = parts[2]
		}
		return rustdeskInstall(rURL, rSrv, rKey, c.Password, col)
	case "rustdesk-uninstall": // снять RustDesk с сервера (1.0.163)
		return rustdeskUninstall(col)
	case "threat-heal": // «🧹 Лечение угрозы»: процессы, карантин, автозагрузка (1.0.90)
		return threatHeal()
	case "clean-temp":
		var total int64
		var files int
		dirs := tempDirs()
		if d := os.Getenv("NM_AGENT_TEMP"); d != "" {
			dirs = []string{d} // tests and diagnostics: clean only this folder
		}
		for _, d := range dirs {
			n, sz := CleanDir(d, 24*time.Hour)
			files += n
			total += sz
		}
		return fmt.Sprintf("Удалено файлов: %d, освобождено %.1f МБ", files, float64(total)/(1<<20)), nil
	case "reboot":
		return reboot(false)
	case "reboot-cancel":
		return reboot(true)
	case "flush-dns":
		return flushDNS()
	case "script-get": // содержимое скрипта задания планировщика — на анализ ИИ (1.0.135)
		return scriptGet(strings.TrimSpace(c.Arg))
	case "psdiag": // тексты скриптов PowerShell (4104) — где лежит запущенный скрипт
		return psdiag()
	case "avdiag": // разбор угроз Defender (статус, процесс, ресурс) + тексты 4104
		return avdiag()
	case "rdp-on":
		return rdpOn()
	case "rdp-off":
		return rdpOff()
	case "rdp-nla-on":
		return rdpNLAOn()
	case "av-on":
		return avOn()
	case "av-off":
		return avOff()
	case "amsi-on":
		return amsiOn()
	case "amsi-off":
		return amsiOff()
	case "av-update":
		return avUpdate()
	case "av-scan":
		return avScan()
	case "wu-scan", "wu-install", "wu-cancel":
		m := wuMon
		if m == nil {
			return "", fmt.Errorf("Центр обновления Windows недоступен")
		}
		switch c.Action {
		case "wu-scan":
			return m.requestScan(), nil
		case "wu-install":
			return m.schedule(c.ID, c.Arg)
		}
		return m.cancel()
	case "sw-scan":
		if swMon == nil {
			return "", fmt.Errorf("опись программ недоступна")
		}
		return swMon.requestScan(), nil
	case "sw-uninstall": // деинсталляция установленной программы (1.0.175)
		return swUninstall(c.Arg)
	case "wpi-list": // ГЛАВНЫЙ: скан папки с установщиками (WPI, 1.0.172)
		return wpiListCmd(c.Arg)
	case "sw-install": // ПК: скачать у главного агента и установить (1.0.172)
		return swInstall(c.Arg, col)
	case "msg": // сообщение пользователям на экран (1.0.48, message.go)
		return messageToUsers(c.Arg)
	case "ps-as": // PowerShell от имени учётной записи администратора (1.0.113)
		if c.Cred == nil || strings.TrimSpace(c.Cred.User) == "" || c.Cred.Password == "" {
			return "", fmt.Errorf("нет логина или пароля учётной записи")
		}
		if strings.ContainsAny(c.Cred.User+c.Cred.Password, "\r\n\x00") {
			return "", fmt.Errorf("недопустимые символы в учётных данных")
		}
		if strings.TrimSpace(c.Arg) == "" {
			return "", fmt.Errorf("пустой скрипт")
		}
		cred := *c.Cred
		c.Cred = nil // креды живут только на время выполнения
		return psAs(cred.User, cred.Password, c.Arg)
	case "refresh":
		resetScanCache()
		if col != nil {
			col.ForceHeavy()
		}
		return "Данные будут обновлены в следующем отчёте", nil
	case "lan-scan": // «📡 Сканировать сеть» из вкладки «Устройства» (1.0.229)
		if lanScanRequest == nil {
			return "", fmt.Errorf("сканер сети ещё не запущен")
		}
		lanScanRequest()
		return "Сканирование сети запущено — устройства появятся в списке после ближайшего отчёта", nil
	case "wol": // «⏻ Включить (WOL)» из вкладки «Устройства» (1.0.51)
		return wolSend(c.Arg)
	case "poll-hw": // «⭯ Опросить сейчас» для узлов «через агента» (1.0.251):
		// панель просит агента переспросить устройство немедленно — из сети
		// панели устройство часто недостижимо, а агент стоит в сети клиента
		id := strings.TrimSpace(c.Arg)
		if id == "" || proberPollHW == nil {
			return "", fmt.Errorf("опрос оборудования недоступен")
		}
		switch proberPollHW(id) {
		case "ok":
			return "Опрос устройства запущен — панель получит данные с ближайшим отчётом (обычно до минуты)", nil
		case "running":
			return "Опрос устройства уже выполняется — панель получит данные с ближайшим отчётом", nil
		}
		return "", fmt.Errorf("узел не найден в списке опроса этого агента (правило не доставлено?)")
	}
	return "", fmt.Errorf("неизвестная команда %q", c.Action)
}

// wolMACRe validates the MAC argument of the «wol» command: AA:BB:CC:DD:EE:FF,
// AA-BB-CC-DD-EE-FF or AABBCCDDEEFF.
var wolMACRe = regexp.MustCompile(`^(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$|^[0-9A-Fa-f]{12}$`)

// normalizeMAC brings the MAC to the form AA:BB:CC:DD:EE:FF.
func normalizeMAC(s string) (string, error) {
	s = strings.TrimSpace(strings.ToUpper(s))
	if !wolMACRe.MatchString(s) {
		return "", fmt.Errorf("неверный MAC «%s»: нужен формат AA:BB:CC:DD:EE:FF", s)
	}
	s = strings.ReplaceAll(s, "-", "")
	if len(s) == 12 {
		var parts [6]string
		for i := range parts {
			parts[i] = s[i*2 : i*2+2]
		}
		s = strings.Join(parts[:], ":")
	}
	return s, nil
}

// wolSend sends the magic packet (Wake-on-LAN) to every local network of the
// computer: a directed broadcast of each subnet plus 255.255.255.255, ports
// 9 and 7 (1.0.51). Whether the computer woke up shows in the network scan
// and in the monitoring.
func wolSend(arg string) (string, error) {
	mac, err := normalizeMAC(arg)
	if err != nil {
		return "", err
	}
	var b [102]byte
	for i := 0; i < 6; i++ {
		b[i] = 0xFF
	}
	var m [6]byte
	for i, p := range strings.Split(mac, ":") {
		v, _ := strconv.ParseUint(p, 16, 8)
		m[i] = byte(v)
	}
	for i := 6; i < len(b); i += 6 {
		copy(b[i:], m[:])
	}
	targets := []string{"255.255.255.255"}
	if ifaces, err := net.Interfaces(); err == nil {
		for _, ifc := range ifaces {
			if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, _ := ifc.Addrs()
			for _, ad := range addrs {
				ipn, ok := ad.(*net.IPNet)
				if !ok || ipn.IP.To4() == nil {
					continue
				}
				ones, bits := ipn.Mask.Size()
				if bits != 32 || ones < 1 || ones >= 31 {
					continue
				}
				ip4 := ipn.IP.To4()
				msk := net.CIDRMask(ones, 32)
				bc := make(net.IP, 4)
				for i := range ip4 {
					bc[i] = ip4[i] | ^msk[i]
				}
				targets = append(targets, bc.String())
			}
		}
	}
	sent := 0
	for _, t := range targets {
		for _, port := range []string{"9", "7"} {
			if c, err := net.DialTimeout("udp", t+":"+port, time.Second); err == nil {
				c.SetWriteDeadline(time.Now().Add(time.Second))
				if _, err := c.Write(b[:]); err == nil {
					sent++
				}
				c.Close()
			}
		}
	}
	if sent == 0 {
		return "", fmt.Errorf("пакет не отправлен ни в одну сеть. Проверьте, что на компьютере включён Wake-on-LAN (BIOS/UEFI и свойства сетевой карты)")
	}
	return fmt.Sprintf("Magic-пакет для %s отправлен (%d адресов: подсети и широковещательные порты 9/7). Компьютер просыпается обычно 5–20 секунд.", mac, sent), nil
}

// CleanDir removes files older than age inside dir (recursively) and empty
// sub-directories. Locked files are skipped.
func CleanDir(dir string, age time.Duration) (files int, bytes int64) {
	dir = filepath.Clean(dir)
	if dir == "" || dir == "." || len(dir) < 4 || !filepath.IsAbs(dir) { // never touch a drive root or a relative path
		return
	}
	cutoff := time.Now().Add(-age)
	var dirs []string
	filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil || p == dir {
			return nil
		}
		if info.IsDir() {
			dirs = append(dirs, p)
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 || info.ModTime().After(cutoff) {
			return nil
		}
		if os.Remove(p) == nil {
			files++
			bytes += info.Size()
		}
		return nil
	})
	for i := len(dirs) - 1; i >= 0; i-- {
		os.Remove(dirs[i]) // succeeds only for empty directories
	}
	return
}
