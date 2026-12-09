//go:build windows

package agent

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func serviceAction(action, name string) (string, error) {
	q := psQuote(name)
	var script string
	switch action {
	case "restart":
		script = "Restart-Service -Name " + q + " -Force -ErrorAction Stop"
	case "start":
		script = "Start-Service -Name " + q + " -ErrorAction Stop"
	default:
		script = "Stop-Service -Name " + q + " -Force -ErrorAction Stop"
	}
	script = "$ErrorActionPreference='Stop'; try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}; " +
		script + "; $s = Get-Service -Name " + q + "; Write-Output ('Состояние службы ' + $s.DisplayName + ': ' + $s.Status)"
	out, err := runPowerShell(script, 3*time.Minute)
	return strings.TrimSpace(string(out)), err
}

// spoolerClean: классический фикс «печать встала» — остановить диспетчер
// печати, удалить файлы из spool\PRINTERS (забитая очередь) и запустить
// службу заново (1.0.90). Служба перезапускается всегда, даже если остановка
// не прошла штатно: сообщение об этом уходит в вывод команды.
func spoolerClean() (string, error) {
	script := `$ErrorActionPreference='Stop'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
$spool = Join-Path $env:SystemRoot 'System32\spool\PRINTERS'
if (-not (Test-Path $spool)) { throw ('нет папки ' + $spool) }
$note = ''
if ((Get-Service -Name Spooler -ErrorAction Stop).Status -ne 'Stopped') {
  try {
    Stop-Service -Name Spooler -Force -ErrorAction Stop
    (Get-Service -Name Spooler).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
  } catch { $note = ' Spooler не остановился штатно: ' + $_.Exception.Message }
}
$files = @(Get-ChildItem -LiteralPath $spool -Force -ErrorAction SilentlyContinue)
$sum = [int64](($files | Measure-Object -Property Length -Sum).Sum)
$removed = 0
foreach ($f in $files) { try { Remove-Item -LiteralPath $f.FullName -Force -Recurse -ErrorAction Stop; $removed++ } catch {} }
$left = @(Get-ChildItem -LiteralPath $spool -Force -ErrorAction SilentlyContinue).Count
$msg = 'Удалено файлов: ' + $removed + ' из ' + $files.Count + ' (' + [math]::Round($sum / 1MB, 1) + ' МБ), осталось в папке: ' + $left + '.' + $note
try {
  Start-Service -Name Spooler -ErrorAction Stop
  (Get-Service -Name Spooler).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
} catch {
  Write-Output ($msg + ' НЕ УДАЛОСЬ ЗАПУСТИТЬ Spooler: ' + $_.Exception.Message)
  throw
}
$msg += ' Служба Spooler: ' + (Get-Service -Name Spooler).Status + '.'
Write-Output $msg
if ($left -gt 0) { Write-Output 'Часть файлов не удалилась (идёт печать или файл занят другой программой).' }`
	out, err := runPowerShell(script, 3*time.Minute)
	return strings.TrimSpace(string(out)), err
}

// rdpOn включает удалённый рабочий стол и правила брандмауэра
// «Удалённый рабочий стол» (внутренние имена правил одинаковы в Windows
// любого языка) (1.0.51).
func rdpOn() (string, error) {
	script := `$ErrorActionPreference='Stop'; try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 0 -Type DWord
$fw = 'правила брандмауэра уже настроены'
try { Enable-NetFirewallRule -Name RemoteDesktop-UserMode-In-TCP,RemoteDesktop-UserMode-In-UDP -ErrorAction Stop; $fw = 'правила брандмауэра включены' } catch {}
Write-Output ('Удалённый рабочий стол включён (' + $fw + '). Проверьте подключение с этого компьютера.')`
	out, err := runPowerShell(script, 3*time.Minute)
	return strings.TrimSpace(string(out)), err
}

// rdpNLAOn включает проверку учётных данных на уровне сети (NLA) в RDP —
// подбор паролей становится невозможен до входа (1.0.51).
func rdpNLAOn() (string, error) {
	script := `$ErrorActionPreference='Stop'; try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name UserAuthentication -Value 1 -Type DWord
$v = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').UserAuthentication
Write-Output ('NLA включён (UserAuthentication=' + $v + '). Открытые RDP-сеансы продолжают работать; старые клиенты (Windows XP/7 без обновлений) подключаться не смогут.')`
	out, err := runPowerShell(script, 3*time.Minute)
	return strings.TrimSpace(string(out)), err
}

// avOn включает защиту Microsoft Defender в реальном времени; если служба
// остановлена — запускает её. Может отказать, когда защитой управляет
// политика или включена защита от подделки — это видно в выводе (1.0.51).
func avOn() (string, error) {
	script := `$ErrorActionPreference='Stop'; try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
try { Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop } catch {
  Write-Output ('Не удалось изменить настройки Defender: ' + $_.Exception.Message)
  Write-Output 'Возможно, защитой управляет политика или другой антивирус, либо включена защита от подделки (Tamper Protection).'
  exit 1
}
$s = Get-Service WinDefend -ErrorAction SilentlyContinue
if ($s -and $s.Status -ne 'Running') { try { Start-Service WinDefend -ErrorAction Stop } catch {} }
$st = Get-MpComputerStatus
Write-Output ('Служба: ' + (Get-Service WinDefend).Status + '; защита в реальном времени: ' + $(if ($st.RealTimeProtectionEnabled) {'включена'} else {'ВЫКЛЮЧЕНА — проверьте политику и защиту от подделки'}))`
	out, err := runPowerShell(script, 3*time.Minute)
	return strings.TrimSpace(string(out)), err
}

// avUpdate обновляет базы Microsoft Defender (Update-MpSignature).
func avUpdate() (string, error) {
	script := `$ErrorActionPreference='Stop'; try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
Update-MpSignature
$st = Get-MpComputerStatus
Write-Output ('Базы обновлены: ' + $st.AntivirusSignatureLastUpdated + ' (возраст: ' + $st.AntivirusSignatureAge + ' дн.)')`
	out, err := runPowerShell(script, 10*time.Minute)
	return strings.TrimSpace(string(out)), err
}

// avScan запускает быструю проверку Microsoft Defender в фоне (MpCmdRun) —
// синхронный скан задержал бы отчёт агента (1.0.51).
func avScan() (string, error) {
	script := `$ErrorActionPreference='Stop'; try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
$mp = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
if (-not (Test-Path $mp)) { throw 'не найден MpCmdRun.exe' }
$p = Start-Process -FilePath $mp -ArgumentList '-Scan','-ScanType','1' -WindowStyle Hidden -PassThru
Write-Output ('Быстрая проверка запущена в фоне (процесс ' + $p.Id + '), обычно занимает несколько минут. Обнаружения — в журнале Windows и при следующем отчёте.')`
	out, err := runPowerShell(script, time.Minute)
	return strings.TrimSpace(string(out)), err
}

func sysExe(name string) string {
	p := filepath.Join(os.Getenv("SystemRoot"), "System32", name)
	if _, err := os.Stat(p); err == nil {
		return p
	}
	return name
}

func runHidden(timeout time.Duration, exe string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	// do not hang on pipes held open by child processes after the timeout
	cmd.WaitDelay = 5 * time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	out, err := cmd.CombinedOutput()
	return string(fixEncoding(out)), err // console tools print in the OEM code page
}

func reboot(cancel bool) (string, error) {
	if cancel {
		out, err := runHidden(30*time.Second, sysExe("shutdown.exe"), "/a")
		if err == nil {
			out = "Перезагрузка отменена. " + out
		}
		return out, err
	}
	out, err := runHidden(30*time.Second, sysExe("shutdown.exe"), "/r", "/t", "120", "/d", "p:0:0",
		"/c", "NetMonitor: перезагрузка по запросу администратора через 2 минуты")
	if err == nil {
		out = "Сервер будет перезагружен через 2 минуты (отмена — команда «Отменить перезагрузку»). " + out
	}
	return out, err
}

func flushDNS() (string, error) {
	return runHidden(30*time.Second, sysExe("ipconfig.exe"), "/flushdns")
}

func tempDirs() []string {
	var out []string
	if sr := os.Getenv("SystemRoot"); sr != "" {
		out = append(out, filepath.Join(sr, "Temp"))
	}
	drive := os.Getenv("SystemDrive")
	if drive == "" {
		drive = "C:"
	}
	users, _ := os.ReadDir(drive + `\Users`)
	for _, u := range users {
		if u.IsDir() {
			out = append(out, filepath.Join(drive+`\Users`, u.Name(), `AppData\Local\Temp`))
		}
	}
	return out
}

// rustdeskInstall: скачать корпоративный MSI RustDesk по ссылке из Настроек
// сервера и установить молча (1.0.90, кнопка «⬇ Установить RustDesk»).
// Коды msiexec 0 и 3010 (нужна перезагрузка) — успех; после установки
// принудительно обновляются тяжёлые данные, ID появится в «Системе».
// rustdeskDefaultURL: официальный MSI разработчика (1.0.100) —
// github.com/rustdesk/rustdesk/releases: самодостаточный установщик, ставит
// службу RustDesk без дополнительных докачек. Раньше по умолчанию шла
// обёртка CSL (1.0.96, 0.2 МБ): сама докачивала RustDesk и писала конфиг с
// UTF-8 BOM (служба падала), а служба после её установки могла не появиться
// вовсе («Служба RustDesk ?» в журнале). Своя ссылка в Настройках
// (rustdeskMsiUrl) по-прежнему имеет приоритет; адрес сервера и ключ из
// Настроек пишутся в конфиг после установки (mergeRustDeskConfig).
const rustdeskDefaultURL = "https://github.com/rustdesk/rustdesk/releases/download/1.5.5/rustdesk-1.5.5-x86_64.msi"

func rustdeskInstall(url, server, key string, col *Collector) (string, error) {
	if strings.TrimSpace(url) == "" {
		url = rustdeskDefaultURL
	}
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		return "", fmt.Errorf("нужна ссылка http(s) на MSI")
	}
	dst := filepath.Join(os.TempDir(), "rustdesk-install.msi")
	client := &http.Client{Timeout: 20 * time.Minute}
	resp, err := client.Get(url)
	if err != nil {
		return "", fmt.Errorf("скачивание MSI: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("скачивание MSI: HTTP %d", resp.StatusCode)
	}
	f, err := os.Create(dst)
	if err != nil {
		return "", err
	}
	n, cerr := io.Copy(f, resp.Body)
	f.Close()
	if cerr != nil {
		return "", fmt.Errorf("скачивание MSI: %v", cerr)
	}
	if n < 1024 {
		return "", fmt.Errorf("скачанный файл пуст (%d байт)", n)
	}
	// MSI — OLE-контейнер (сигнатура D0 CF 11 E0). Если по ссылке пришло
	// другое (HTML-страница, старая обёртка), msiexec отвечает невнятным 1603 —
	// говорим прямо, что ссылка ведёт не на MSI.
	hf, oerr := os.Open(dst)
	if oerr != nil {
		return "", oerr
	}
	hdr := make([]byte, 4)
	_, herr := io.ReadFull(hf, hdr)
	hf.Close()
	if herr != nil || hdr[0] != 0xD0 || hdr[1] != 0xCF || hdr[2] != 0x11 || hdr[3] != 0xE0 {
		return "", fmt.Errorf("по ссылке не MSI-файл — проверьте ссылку в Настройках: %s", url)
	}
	// Служба и процессы RustDesk держат файлы предыдущей установки — типичная
	// причина msiexec 1603. Гасим перед установкой, после — поднимаем.
	stopRustDeskService()
	log := filepath.Join(os.TempDir(), "rustdesk-install.log")
	cmd := exec.Command("msiexec", "/i", dst, "/qn", "/norestart", "/l*v", log)
	out, err := cmd.CombinedOutput()
	code := -1
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	if err != nil && code != 0 && code != 3010 {
		// хвост журнала msiexec — в ответ команды: причина сбоя видна в панели,
		// а не только в локальном файле на удалённой машине
		msg := fmt.Sprintf("msiexec код %d\n%s", code, strings.TrimSpace(string(out)))
		if tl := tailFileLines(log, 25); tl != "" {
			msg += "\n— журнал установки (хвост) —\n" + tl
		}
		exec.Command("sc", "start", "RustDesk").Run() // служба не должна уйти из-за попытки
		return msg, fmt.Errorf("тихая установка завершилась с кодом %d (журнал: %s)", code, log)
	}
	// ставили/обновляли MSI: при чистой установке MSI запускает службу сам,
	// при обновлении поверх работающей — не всегда, поднимаем сами
	exec.Command("sc", "start", "RustDesk").Run()
	// ярлык RustDesk на рабочий стол не ставим (1.0.99): доступ — через
	// кнопку NetMonitor и заявку «Позвать администратора»
	removeRustDeskShortcuts()
	// Конфиг корпоративного сервера (1.0.99): опции пишутся в RustDesk2.toml
	// под [options] — в профиль службы, ProgramData\config и профили
	// пользователей; раньше писали в ProgramData\RustDesk\RustDesk.toml,
	// который RustDesk не читает как Config, — ключи игнорировались молча.
	// Заодно чинится UTF-8 BOM, который пишет обёртка CSL
	// (Set-Content -Encoding UTF8): служба на таком конфиге падает и
	// интерфейс закрывается сразу после запуска.
	paths := rustDeskConfigPaths()
	changed := 0
	var firstErr error
	if server != "" || key != "" {
		for _, p := range paths {
			if err := mergeRustDeskConfig(p, server, key); err != nil {
				if firstErr == nil {
					firstErr = err
				}
			} else {
				changed++
			}
		}
	} else {
		for _, p := range paths {
			if ok, err := fixRustDeskConfigBOM(p); err == nil && ok {
				changed++
			}
		}
	}
	cfgNote := ""
	switch {
	case changed > 0 && server == "" && key == "":
		cfgNote = fmt.Sprintf("; убран BOM в %d файлах конфига (писал установщик CSL), служба перезапущена", changed)
	case changed > 0:
		cfgNote = fmt.Sprintf("; конфиг корпоративного сервера записан в %d файлов, служба перезапущена", changed)
	case server == "" && key == "":
		// молчаливый пропуск запутывал: установка «успешна», а агент не на
		// корпоративном сервере — говорим прямо, чего не хватает
		cfgNote = "; конфиг сервера не записан — заполните IP и ключ в блоке «Установка агента» и нажмите «Сохранить»"
	case firstErr != nil:
		cfgNote = "; конфиг сервера НЕ записан: " + firstErr.Error()
	default:
		cfgNote = "; конфиг сервера не записан — нет доступных файлов конфига"
	}
	if changed > 0 {
		restartRustDeskService()
	}
	// статус ПОСЛЕ перезапуска, чтобы в журнале было видно текущее состояние
	// (sc query на русской Windows отдаёт OEM — берём английский статус
	// одним словом из Get-Service, без кракозябр)
	svc := "?"
	if sout, serr := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
		"(Get-Service -Name RustDesk -ErrorAction SilentlyContinue).Status").CombinedOutput(); serr == nil {
		if s := strings.TrimSpace(string(sout)); s != "" {
			svc = s
		}
	}
	if col != nil {
		col.ForceHeavy() // RustDesk2.toml собирается в тяжёлом сборе — ID сразу в следующем отчёте
	}
	return fmt.Sprintf("MSI скачан (%.1f МБ) и установлен, msiexec код %d. Служба RustDesk: %s%s. ID появится в «Системе» в ближайшем отчёте.", float64(n)/(1<<20), code, svc, cfgNote), nil
}

// rustDeskConfigPaths: файлы RustDesk2.toml, в которые пишутся опции, —
// профиль службы (unattended-доступ), ProgramData\config и профили тех
// пользователей, у кого RustDesk уже запускался.
func rustDeskConfigPaths() []string {
	paths := []string{
		`C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config\RustDesk2.toml`,
		filepath.Join(os.Getenv("ProgramData"), "RustDesk", "config", "RustDesk2.toml"),
	}
	usersDir := os.Getenv("SystemDrive") + `\Users`
	if entries, err := os.ReadDir(usersDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			switch e.Name() {
			case "Public", "Default", "Default User", "All Users", "SYSTEM", "defaultuser0":
				continue
			}
			base := filepath.Join(usersDir, e.Name(), "AppData", "Roaming", "RustDesk")
			if fi, err := os.Stat(base); err == nil && fi.IsDir() {
				paths = append(paths, filepath.Join(base, "config", "RustDesk2.toml"))
			}
		}
	}
	return paths
}

// stopRustDeskService: остановить службу RustDesk и дождаться Stopped, затем
// убить процессы — работающие rustdesk держат файлы предыдущей установки, и
// msiexec отвечает на это кодом 1603. Для установки; обычный перезапуск
// конфига использует restartRustDeskService.
func stopRustDeskService() {
	exec.Command("sc", "stop", "RustDesk").Run()
	for i := 0; i < 20; i++ {
		out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
			"(Get-Service -Name RustDesk -ErrorAction SilentlyContinue).Status").CombinedOutput()
		st := strings.TrimSpace(string(out))
		if err == nil && (st == "Stopped" || st == "") {
			break // остановлена; пусто — службы нет (обновление MSI создаст её)
		}
		time.Sleep(500 * time.Millisecond)
	}
	exec.Command("taskkill", "/F", "/IM", "rustdesk.exe").Run()
}

// restartRustDeskService: stop через SCM с ожиданием остановки — sc stop
// асинхронный, старт сразу после него не всегда проходит, — затем start.
func restartRustDeskService() {
	exec.Command("sc", "stop", "RustDesk").Run()
	for i := 0; i < 20; i++ {
		out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
			"(Get-Service -Name RustDesk -ErrorAction SilentlyContinue).Status").CombinedOutput()
		if err == nil && strings.TrimSpace(string(out)) == "Stopped" {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	exec.Command("sc", "start", "RustDesk").Run()
	time.Sleep(1000 * time.Millisecond)
}

// tailFileLines: последние n строк файла (хвост ~8 КБ) — хвост журнала msiexec
// уходит в ответ команды, чтобы причина сбоя установки была видна в панели,
// а не только в локальном файле на удалённой машине.
func tailFileLines(path string, n int) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return ""
	}
	const max = int64(8 << 10)
	var off int64
	if fi.Size() > max {
		off = fi.Size() - max
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return ""
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	if off > 0 && len(lines) > 0 {
		lines = lines[1:] // первая строка обрезана поиском позиции
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

// removeRustDeskShortcuts: ярлык RustDesk на рабочий стол не ставим (1.0.99):
// доступ для пользователя — через кнопку NetMonitor «Установить RustDesk» и
// заявку «Позвать администратора», отдельный ярлык не нужен. Убираем и
// общий (Public Desktop), и ярлыки профилей пользователей.
func removeRustDeskShortcuts() {
	var paths []string
	if d := os.Getenv("Public"); d != "" {
		paths = append(paths, filepath.Join(d, "Desktop", "RustDesk.lnk"))
	} else {
		paths = append(paths, `C:\Users\Public\Desktop\RustDesk.lnk`)
	}
	if users := os.Getenv("SystemDrive") + `\Users`; users != "" {
		if entries, err := os.ReadDir(users); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					paths = append(paths, filepath.Join(users, e.Name(), "Desktop", "RustDesk.lnk"))
				}
			}
		}
	}
	for _, p := range paths {
		os.Remove(p) // нет файла — не ошибка
	}
}
