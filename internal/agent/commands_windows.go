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
// rustdeskDefaultURL: установщик CSL (1.0.96) — обёртка из репозитория проекта:
// сама скачивает RustDesk 1.4.1 и пишет RustDesk.toml со вшитым ключом сервера,
// поэтому конфиг применяется, даже если IP/ключ не были сохранены в панели.
// Своя ссылка в Настройках (rustdeskMsiUrl) по-прежнему имеет приоритет;
// официальный MSI разработчика: github.com/rustdesk/rustdesk/releases (1.4.5).
const rustdeskDefaultURL = "https://raw.githubusercontent.com/zigorminsk-debug/dashboard-client/main/CSL-RustDesk1.4.1.msi"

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
	log := filepath.Join(os.TempDir(), "rustdesk-install.log")
	cmd := exec.Command("msiexec", "/i", dst, "/qn", "/norestart", "/l*v", log)
	out, err := cmd.CombinedOutput()
	code := -1
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	if err != nil && code != 0 && code != 3010 {
		return fmt.Sprintf("msiexec код %d\n%s", code, string(out)), fmt.Errorf("тихая установка завершилась с кодом %d (журнал: %s)", code, log)
	}
	// Статус службы — через PowerShell: sc query на русской Windows отдаёт
	// локализованные заголовки в OEM-кодировке, которые после JSON-кодирования
	// в журнале выглядят как «квадраты», а поиск «STATE» не срабатывает и в
	// сообщение попадает весь дамп (1.0.96). Get-Service отдаёт английское
	// состояние одним словом (Running/Stopped) — читаемо и без кракозябр.
	svc := "?"
	if sout, serr := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
		"(Get-Service -Name RustDesk -ErrorAction SilentlyContinue).Status").CombinedOutput(); serr == nil {
		if s := strings.TrimSpace(string(sout)); s != "" {
			svc = s
		}
	}
	cfgNote := ""
	switch {
	case server == "" && key == "":
		// молчаливый пропуск запутывал: установка «успешна», а агент не на
		// корпоративном сервере — говорим прямо, чего не хватает
		cfgNote = "; конфиг сервера не записан — заполните IP и ключ в блоке «Установка агента» и нажмите «Сохранить»"
	default:
		// конфиг корпоративного сервера — до перезапуска службы, чтобы
		// RustDesk подхватил его при старте
		cfgPath := filepath.Join(os.Getenv("ProgramData"), "RustDesk", "RustDesk.toml")
		if err := mergeRustDeskConfig(cfgPath, server, key); err != nil {
			cfgNote = "; конфиг сервера НЕ записан: " + err.Error()
		} else {
			exec.Command("sc.exe", "stop", "RustDesk").Run()
			time.Sleep(1500 * time.Millisecond)
			exec.Command("sc.exe", "start", "RustDesk").Run()
			cfgNote = "; конфиг корпоративного сервера записан, служба перезапущена"
		}
	}
	if col != nil {
		col.ForceHeavy() // RustDesk.toml собирается в тяжёлом сборе — ID сразу в следующем отчёте
	}
	return fmt.Sprintf("MSI скачан (%.1f МБ) и установлен, msiexec код %d. Служба RustDesk: %s%s. ID появится в «Системе» в ближайшем отчёте.", float64(n)/(1<<20), code, svc, cfgNote), nil
}
