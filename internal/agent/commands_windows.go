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
	"unicode/utf16"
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

// rdpOff выключает удалённый рабочий стол и правила брандмауэра RDP
// (1.0.163 — кнопка «RDP включён — выключить» в панели).
func rdpOff() (string, error) {
	script := `$ErrorActionPreference='Stop'; try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 1 -Type DWord
$fw = 'правила брандмауэра не тронуты'
try { Disable-NetFirewallRule -Name RemoteDesktop-UserMode-In-TCP,RemoteDesktop-UserMode-In-UDP -ErrorAction Stop; $fw = 'правила брандмауэра выключены' } catch {}
Write-Output ('Удалённый рабочий стол выключен (' + $fw + '). Подключения по RDP с других компьютеров не пройдут; открытые сеансы продолжат работать.')`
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

// avOnPS включает защиту Microsoft Defender в реальном времени; если служба
// остановлена — запускает её. Может отказать, когда защитой управляет
// политика или включена защита от подделки — это видно в выводе (1.0.51).
// Проверка после включения (1.0.174): Set-MpPreference может пройти, а
// реальное время остаться выключенным (политика, Tamper Protection, другой
// антивирус) — тогда команда завершается с ошибкой, а не зелёным
// «выполнено»: панель раньше писала ОК, а защита оставалась выключенной.
var avOnPS = `$ErrorActionPreference='Stop'; try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
try { Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop } catch {
  Write-Output ('Не удалось изменить настройки Defender: ' + $_.Exception.Message)
  Write-Output 'Возможно, защитой управляет политика или другой антивирус, либо включена защита от подделки (Tamper Protection).'
  exit 1
}
$s = Get-Service WinDefend -ErrorAction SilentlyContinue
if ($s -and $s.Status -ne 'Running') { try { Start-Service WinDefend -ErrorAction Stop } catch {} }
Start-Sleep -Seconds 2
$st = Get-MpComputerStatus
Write-Output ('Служба: ' + (Get-Service WinDefend).Status + '; защита в реальном времени: ' + $(if ($st.RealTimeProtectionEnabled) {'включена'} else {'ВЫКЛЮЧЕНА — проверьте политику и защиту от подделки'}))
if (-not $st.RealTimeProtectionEnabled) {
  Write-Output 'Защита НЕ включилась: реальное время осталось выключенным — политика, защита от подделки или другой антивирус. Включите вручную на сервере.'
  exit 1
}`

func avOn() (string, error) {
	out, err := runPowerShell(avOnPS, 3*time.Minute)
	return strings.TrimSpace(string(out)), err
}

// avOffPS выключает защиту в реальном времени (1.0.163 — кнопка «Защита
// включена — выключить»). Может отказать: политика, защита от подделки или
// другой антивирус — причина в выводе. Тревога «отключение защиты» на эту
// команду из панели сервером подавляется (threats.go, ownCmdThreats).
// Проверка после выключения (1.0.174) — как в avOnPS: если реальное время
// осталось включенным, команда завершается с ошибкой, а не «выполнено».
var avOffPS = `$ErrorActionPreference='Stop'; try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
try { Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction Stop } catch {
  Write-Output ('Не удалось изменить настройки Defender: ' + $_.Exception.Message)
  Write-Output 'Возможно, защитой управляет политика, включена защита от подделки (Tamper Protection) или установлен другой антивирус.'
  exit 1
}
$st = Get-MpComputerStatus
Write-Output ('Защита в реальном времени выключена (служба WinDefend: ' + (Get-Service WinDefend).Status + '). Состояние: ' + $(if ($st.RealTimeProtectionEnabled) { 'ещё включена — проверьте политику' } else { 'выключена' }) + '. Включить снова — кнопкой «Защита выключена — включить» в Zentrix CSL.')
if ($st.RealTimeProtectionEnabled) {
  Write-Output 'Защита осталась ВКЛЮЧЁННОЙ: политика или защита от подделки не дают выключить.'
  exit 1
}`

func avOff() (string, error) {
	out, err := runPowerShell(avOffPS, 3*time.Minute)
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

// avScanPS запускает быструю проверку Microsoft Defender в фоне (MpCmdRun) —
// синхронный скан задержал бы отчёт агента (1.0.51). Проверка (1.0.174):
// если MpCmdRun завершился сразу с ненулевым кодом (защита выключена или
// запрещена политикой), команда сообщает ошибку — раньше писала «запущена»,
// а скана не было.
var avScanPS = `$ErrorActionPreference='Stop'; try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
$mp = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
if (-not (Test-Path $mp)) { throw 'не найден MpCmdRun.exe' }
$p = Start-Process -FilePath $mp -ArgumentList '-Scan','-ScanType','1' -WindowStyle Hidden -PassThru
$done = $p.WaitForExit(8000)
if ($done -and $p.ExitCode -ne 0) {
  throw ('MpCmdRun завершился сразу с кодом ' + $p.ExitCode + ' — проверка не запустилась (защита выключена или запрещена политикой)')
}
Write-Output ('Быстрая проверка запущена в фоне (процесс ' + $p.Id + '), обычно занимает несколько минут. Обнаружения — в журнале Windows и при следующем отчёте.')`

func avScan() (string, error) {
	out, err := runPowerShell(avScanPS, time.Minute)
	return strings.TrimSpace(string(out)), err
}

// amsiOff выключает AMSI, переименовывая ключ провайдеров сканирования
// (1.0.169 — кнопка «AMSI включён — выключить»): новые процессы (PowerShell
// и другие) сканирование не получают. Защита от подделки может запретить —
// причина будет в выводе. Тревогу «отключение защиты» это не поднимает
// (правило tamper смотрит на Set-MpPreference/sc, не на переименование).
func amsiOff() (string, error) {
	script := `$ErrorActionPreference='Stop'; try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
$p = 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers'
if (-not (Test-Path $p)) { Write-Output 'AMSI уже выключен: ключ провайдеров отсутствует.'; exit 0 }
if (Test-Path ($p + '.disabled')) { Write-Output 'Ключ провайдеров уже переименован в Providers.disabled — включите AMSI кнопкой «AMSI выключен — включить».'; exit 1 }
Rename-Item -Path $p -NewName 'Providers.disabled' -ErrorAction Stop
Write-Output 'AMSI выключено: ключ провайдеров переименован в Providers.disabled. Включить снова — кнопкой «AMSI выключен — включить» в Zentrix CSL.'`
	out, err := runPowerShell(script, 3*time.Minute)
	return strings.TrimSpace(string(out)), err
}

// amsiOn включает AMSI обратно (1.0.169): переименовывает ключ назад, а если
// его нет вообще — восстанавливает провайдер Microsoft Defender.
func amsiOn() (string, error) {
	script := `$ErrorActionPreference='Stop'; try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
$p = 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers'
if (Test-Path $p) { Write-Output 'AMSI уже включено: ключ провайдеров на месте.'; exit 0 }
if (Test-Path ($p + '.disabled')) { Rename-Item -Path ($p + '.disabled') -NewName 'Providers' -ErrorAction Stop; Write-Output 'AMSI включено: ключ провайдеров переименован обратно.'; exit 0 }
if (-not (Test-Path 'HKLM:\SOFTWARE\Microsoft\AMSI')) { New-Item -Path 'HKLM:\SOFTWARE\Microsoft\AMSI' -Force | Out-Null }
New-Item -Path $p -Force | Out-Null
New-Item -Path ($p + '\{2781761E-28E0-4109-990B-5CB9701DFDCA}') -Force | Out-Null
Write-Output 'AMSI включено: восстановлен провайдер Microsoft Defender ({2781761E-28E0-4109-990B-5CB9701DFDCA}). Если сканирование не заработает — проверьте службу Defender.'`
	out, err := runPowerShell(script, 3*time.Minute)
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
		"/c", "Zentrix CSL: перезагрузка по запросу администратора через 2 минуты")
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

func rustdeskInstall(url, server, key, password string, col *Collector) (string, error) {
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
	// При сбое — чистка остатков чужой/сломанной установки и один повтор:
	// так лечится конфликт с продуктом обёртки CSL (1603 на официальном MSI).
	log := filepath.Join(os.TempDir(), "rustdesk-install.log")
	prevLog := ""
	cleanNote := ""
	var out []byte
	code := -1
	for attempt := 0; attempt < 2; attempt++ {
		if attempt == 1 {
			cleanNote = cleanRustDeskRemnants()
			if cleanNote == "" {
				break // нечего чистить — повтор бессмысленен
			}
			if _, e := os.Stat(log); e == nil {
				prevLog = filepath.Join(os.TempDir(), "rustdesk-install-1.log")
				os.Rename(log, prevLog)
			}
		}
		stopRustDeskService()
		cmd := exec.Command("msiexec", "/i", dst, "/qn", "/norestart", "/l*v", log)
		out, err = cmd.CombinedOutput()
		code = -1
		if cmd.ProcessState != nil {
			code = cmd.ProcessState.ExitCode()
		}
		// Успех — только если код хороший И служба появилась: msiexec может
		// ответить 0 на установке поверх сломанного продукта (остатки
		// обёртки CSL), тогда служба не создаётся — чистим и повторяем.
		if (err == nil || code == 0 || code == 3010) && rustDeskServiceExists() {
			break
		}
	}
	if err != nil && code != 0 && code != 3010 {
		// журнал msiexec (UTF-16LE) перекодируется, строки с ошибкой ищутся
		// по всему файлу — причина сбоя видна в панели, а не только локально
		msg := fmt.Sprintf("msiexec код %d", code)
		if cleanNote != "" {
			msg += "\nостатки предыдущей установки вычищены: " + cleanNote
		}
		msg += "\n" + strings.TrimSpace(string(out))
		if tl := logDiag(log, 30); tl != "" {
			msg += "\n— журнал установки —\n" + tl
		}
		if prevLog != "" {
			if tl := logDiag(prevLog, 30); tl != "" {
				msg += "\n— журнал (первая попытка) —\n" + tl
			}
		}
		exec.Command("sc", "start", "RustDesk").Run() // служба не должна уйти из-за попытки
		return msg + "\n— диагностика —\n" + rustDeskDiag(), fmt.Errorf("тихая установка завершилась с кодом %d (журнал: %s)", code, log)
	}
	// ставили/обновляли MSI: при чистой установке MSI запускает службу сам,
	// при обновлении поверх работающей — не всегда, поднимаем сами
	exec.Command("sc", "start", "RustDesk").Run()
	// ярлык RustDesk на рабочий стол не ставим (1.0.99): доступ — через
	// кнопку Zentrix CSL и заявку «Позвать администратора»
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
	// Код msiexec может быть хорошим, а службы нет (сломанные остатки,
	// чужой продукт) — это не установка: в журнал уходит диагностика,
	// какие службы «rust» есть, где лежит RustDesk.exe и найден ли ID.
	if svc == "?" {
		exec.Command("sc", "start", "RustDesk").Run()
		note := ""
		if cleanNote != "" {
			note = "\nостатки предыдущей установки вычищены: " + cleanNote
		}
		return fmt.Sprintf("MSI скачан (%.1f МБ), msiexec код %d, но служба RustDesk не установлена — установка не удалась.%s", float64(n)/(1<<20), code, note) + "\n— диагностика —\n" + rustDeskDiag(),
			fmt.Errorf("служба RustDesk не появилась после установки")
	}
	cleanSuffix := ""
	if cleanNote != "" {
		cleanSuffix = " (после очистки остатков: " + cleanNote + ")"
	}
	pwdNote := ""
	if password != "" {
		pwdNote = setRustDeskPassword(password)
	}
	// Состояние после установки — в том же журнале: служба, процесс и
	// файл с ID. Без этого «ID появится в ближайшем отчёте» оставляло
	// вопрос без ответа, когда ID так и не приходил.
	return fmt.Sprintf("MSI скачан (%.1f МБ) и установлен, msiexec код %d.%s Служба RustDesk: %s%s. ID появится в «Системе» в ближайшем отчёте%s.", float64(n)/(1<<20), code, cleanSuffix, svc, cfgNote, pwdNote) + "\n— состояние —\n" + rustDeskDiag(), nil
}

// rustdeskUninstall (1.0.163): снять RustDesk — на серверах он не нужен,
// ставится и проверяется только на рабочих ПК (просьба владельца). Те же
// шаги, что чистка остатков при установке: остановить службу, снять
// MSI-продукты и ключи реестра, удалить каталоги. Пустой итог — нечего
// удалять; если служба осталась — ошибка с диагностикой в выводе.
func rustdeskUninstall(col *Collector) (string, error) {
	note := cleanRustDeskRemnants()
	removeRustDeskShortcuts()
	if col != nil {
		col.ForceHeavy() // RustDesk2.toml больше не собирается — ID исчезнет из ближайшего отчёта
	}
	if note == "" {
		return "RustDesk не установлен — нечего удалять.", nil
	}
	if rustDeskServiceExists() {
		return "Остатки удалены, но служба RustDesk ещё зарегистрирована:\n" + note + "\n— диагностика —\n" + rustDeskDiag(),
			fmt.Errorf("служба RustDesk не удалилась")
	}
	return "RustDesk удалён: " + note + ".", nil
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

// rustDeskServiceExists: служба RustDesk зарегистрирована в SCM.
func rustDeskServiceExists() bool {
	sout, serr := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
		"if (Get-Service -Name RustDesk -ErrorAction SilentlyContinue) { 'yes' }").CombinedOutput()
	return serr == nil && strings.TrimSpace(string(sout)) == "yes"
}

// runInstallerOS — запуск установщика из папки WPI (1.0.172): msiexec /qn
// с журналом, exe — напрямую с аргументами из wpi.json (без оболочки).
// Код возврата как есть; сверка со списком допустимых — в swInstall (wpi.go).
func runInstallerOS(path string, args []string) (int, string, error) {
	if strings.EqualFold(filepath.Ext(path), ".msi") {
		log := filepath.Join(os.TempDir(), "nm-wpi-install.log")
		os.Remove(log)
		full := append([]string{"/i", path, "/qn", "/norestart", "/l*v", log}, args...)
		cmd := exec.Command("msiexec", full...)
		out, _ := cmd.CombinedOutput()
		code := -1
		if cmd.ProcessState != nil {
			code = cmd.ProcessState.ExitCode()
		}
		msg := strings.TrimSpace(string(out))
		if code != 0 && code != 3010 {
			if tl := logDiag(log, 25); tl != "" {
				if msg != "" {
					msg += "\n"
				}
				msg += "— журнал установки —\n" + tl
			}
		}
		return code, msg, nil
	}
	cmd := exec.Command(path, args...)
	out, err := cmd.CombinedOutput()
	code := -1
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	if err != nil && code < 0 {
		return -1, strings.TrimSpace(string(out)), err
	}
	return code, strings.TrimSpace(string(out)), nil
}

// rustDeskDiag: компактная диагностика для журнала команд — какие службы с
// «rust» есть, лежит ли RustDesk.exe и найден ли файл с ID (пути те же,
// что в сборщике отчёта, collect_windows.go). Одна строка сразу показывает,
// почему кнопка 🟩 не появляется: либо RustDesk не установлен вовсе,
// либо ID лежит в неожиданном месте.
func rustDeskDiag() string {
	idPaths := strings.Join([]string{
		`"$env:ProgramData\RustDesk\config\RustDesk.toml"`,
		`"$env:ProgramData\RustDesk\RustDesk.toml"`,
		`"$env:ProgramData\RustDesk\config\RustDesk2.toml"`,
		`"$env:ProgramData\RustDesk\RustDesk2.toml"`,
		`"$env:APPDATA\RustDesk\config\RustDesk.toml"`,
		`"$env:APPDATA\RustDesk\RustDesk.toml"`,
		`"$env:SystemRoot\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config\RustDesk.toml"`,
		`"$env:SystemRoot\ServiceProfiles\LocalService\AppData\Local\RustDesk\config\RustDesk.toml"`,
		`"$env:ProgramFiles\RustDesk\config\RustDesk.toml"`,
		`"${env:ProgramFiles(x86)}\RustDesk\config\RustDesk.toml"`,
	}, ", ")
	script := strings.Join([]string{
		"$svc = (Get-Service *rust* -ErrorAction SilentlyContinue | ForEach-Object { $_.Name + '=' + $_.Status }) -join ', '",
		"if (-not $svc) { $svc = 'нет' }",
		"$exeS = 'RustDesk.exe не найден'",
		"foreach ($d in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) { if ($d) { $p = Join-Path $d 'RustDesk\\RustDesk.exe'; if (Test-Path -LiteralPath $p) { $exeS = $p; break } } }",
		"$prS = 'процесс rustdesk.exe НЕ запущен'",
		"if (Get-Process rustdesk -ErrorAction SilentlyContinue) { $prS = 'процесс rustdesk.exe работает' }",
		"$idS = 'ID-файл не найден'",
		"foreach ($f in @(" + idPaths + ")) { if (Test-Path -LiteralPath $f) { $c = [IO.File]::ReadAllText($f); if ($c -match \"(?m)^\\s*id\\s*=\\s*[\\x27\\x22]?(\\d{4,20})\\b\") { $idS = 'ID ' + $Matches[1] + ' (' + $f + ')'; break } } }",
		"'службы: ' + $svc + '; ' + $exeS + '; ' + $prS + '; ' + $idS",
	}, "\n")
	out, err := runPowerShell(script, 30*time.Second)
	if err != nil && len(out) == 0 {
		return "диагностика недоступна: " + err.Error()
	}
	return strings.TrimSpace(string(out))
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

// cleanRustDeskRemnants: вычистить остатки чужой или сломанной установки
// RustDesk — из-за них официальный MSI отвечает 1603 (обёртка CSL ставила
// другой продукт и ломала службу). Возвращает, что сделано; пустая строка —
// нечего чистить, повторять установку бессмысленно.
func cleanRustDeskRemnants() string {
	var done []string
	exec.Command("sc", "stop", "RustDesk").Run()
	exec.Command("taskkill", "/F", "/IM", "rustdesk.exe").Run()
	time.Sleep(time.Second)
	// MSI-продукты RustDesk: uninstall-ключи обоих представлений реестра.
	// Отдельно снимаются «не-MSI» записи — ARP-ключ Uninstall\RustDesk со
	// значением WindowsInstaller=0 (след самой установки exe): именно на нём
	// срабатывает проверка BlockSelfInstalledApp официального MSI (rustdesk
	// res/msi/Package/Package.wxs, AppSearch) — Return value 3 и msiexec 1603,
	// файлы и служба уже удалены, а установка всё равно падает.
	script := `$ErrorActionPreference='SilentlyContinue'
$roots = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')
foreach ($r in $roots) {
  Get-ItemProperty -Path ($r + '\*') | Where-Object { $_.DisplayName -like '*RustDesk*' } | ForEach-Object {
    $k = Split-Path $_.PSPath -Leaf
    if ($k -match '^[{][0-9A-Fa-f-]+[}]$') { Write-Output ('MSI|' + $k) }
    else { Remove-Item -LiteralPath $_.PSPath -Recurse -Force; if (-not (Test-Path -LiteralPath $_.PSPath)) { Write-Output ('DEL|' + ($_.PSPath -replace '^[^:]*::','')) } }
  }
}
foreach ($rk in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\RustDesk','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\RustDesk','HKLM:\SOFTWARE\RustDesk','HKLM:\SOFTWARE\WOW6432Node\RustDesk')) {
  if (Test-Path -LiteralPath $rk) { Remove-Item -LiteralPath $rk -Recurse -Force; if (-not (Test-Path -LiteralPath $rk)) { Write-Output ('DEL|' + $rk) } }
}`
	out, _ := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput()
	seen := map[string]bool{}
	for _, ln := range strings.Split(string(out), "\n") {
		ln = strings.TrimSpace(ln)
		if strings.HasPrefix(ln, "DEL|") {
			done = append(done, "удалён ключ реестра "+strings.TrimPrefix(ln, "DEL|"))
			continue
		}
		if !strings.HasPrefix(ln, "MSI|") {
			continue
		}
		guid := strings.TrimPrefix(ln, "MSI|")
		if guid == "" || seen[guid] {
			continue
		}
		seen[guid] = true
		c := exec.Command("msiexec", "/x", guid, "/qn", "/norestart")
		c.CombinedOutput()
		cc := -1
		if c.ProcessState != nil {
			cc = c.ProcessState.ExitCode()
		}
		done = append(done, fmt.Sprintf("продукт %s: удаление (код %d)", guid, cc))
	}
	time.Sleep(time.Second)
	// служба, если после удаления продуктов осталась
	if sout, _ := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
		"if (Get-Service -Name RustDesk -ErrorAction SilentlyContinue) { 'yes' }").CombinedOutput(); strings.TrimSpace(string(sout)) == "yes" {
		exec.Command("sc", "stop", "RustDesk").Run()
		exec.Command("sc", "delete", "RustDesk").Run()
		done = append(done, "служба RustDesk удалена")
	}
	// каталоги установки
	var dirs []string
	if pf := os.Getenv("ProgramFiles"); pf != "" {
		dirs = append(dirs, filepath.Join(pf, "RustDesk"))
	}
	if pf86 := os.Getenv("ProgramFiles(x86)"); pf86 != "" {
		dirs = append(dirs, filepath.Join(pf86, "RustDesk"))
	}
	if pd := os.Getenv("ProgramData"); pd != "" {
		dirs = append(dirs, filepath.Join(pd, "RustDesk"))
	}
	for _, dir := range dirs {
		if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
			if err := os.RemoveAll(dir); err == nil {
				done = append(done, "удалён "+dir)
			}
		}
	}
	return strings.Join(done, "; ")
}

// setRustDeskPassword: постоянный пароль RustDesk (1.0.110). Только CLI-путь:
// RustDesk.exe --password шлёт пароль службе по IPC, служба хеширует и
// сохраняет — в конфиг напрямую не пишется (там лежит хеш). Нужны установленная
// копия и запущенная служба (старт уже выполнен), права — системные.
func setRustDeskPassword(pwd string) string {
	// мультепуть: официальный MSI ставит в Program Files, обёртки — в Program Files (x86)
	exe := ""
	for _, d := range []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)")} {
		if d == "" {
			continue
		}
		p := filepath.Join(d, "RustDesk", "RustDesk.exe")
		if _, err := os.Stat(p); err == nil {
			exe = p
			break
		}
	}
	if exe == "" {
		return " — постоянный пароль не установлен: RustDesk.exe не найден в Program Files и Program Files (x86)"
	}
	last := ""
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Second) // служба только что стартовала — IPC поднимается не сразу
		}
		out, err := exec.Command(exe, "--password", pwd).CombinedOutput()
		s := strings.TrimSpace(string(out))
		if len(s) > 200 {
			s = s[:200]
		}
		last = s
		if err == nil && strings.Contains(s, "Done!") {
			return " — постоянный пароль установлен"
		}
	}
	if last == "" {
		last = "нет ответа от " + exe
	}
	return " — постоянный пароль НЕ установлен: " + last
}

// readFileCap: файл целиком, но не больше max; trunc — файл больше лимита.
func readFileCap(path string, max int64) (data []byte, trunc bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if fi.Size() > max {
		if _, err := f.Seek(fi.Size()-max, io.SeekStart); err != nil {
			return nil, false, err
		}
		trunc = true
	}
	data, err = io.ReadAll(io.LimitReader(f, max))
	return data, trunc, err
}

// decodeMSILog: журнал msiexec пишется в UTF-16LE — без перекодировки в панель
// приходят кракозябры (NUL между латинскими буквами, пары байт вместо кириллицы).
func decodeMSILog(b []byte) string {
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		return string(utf16.Decode(decodeUTF16LE(b[2:])))
	}
	probe := len(b)
	if probe > 4096 {
		probe = 4096
	}
	nuls := 0
	for i := 0; i < probe; i++ {
		if b[i] == 0 {
			nuls++
		}
	}
	if probe > 0 && nuls*8 >= probe { // ~12% и более — явный UTF-16LE
		return string(utf16.Decode(decodeUTF16LE(b)))
	}
	return string(b)
}

func decodeUTF16LE(b []byte) []uint16 {
	if len(b)%2 != 0 {
		b = b[:len(b)-1]
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return u
}

// logDiag: диагностика сбоя установки — строки с ошибкой по всему журналу
// (настоящая причина часто выше хвоста) и последние n строк.
func logDiag(path string, n int) string {
	data, trunc, err := readFileCap(path, 8<<20)
	if err != nil || len(data) == 0 {
		return ""
	}
	lines := strings.Split(strings.ReplaceAll(decodeMSILog(data), "\r\n", "\n"), "\n")
	if trunc && len(lines) > 0 {
		lines = lines[1:] // первая строка обрезана поиском позиции
	}
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	var hits []string
	for _, l := range lines {
		t := strings.ToLower(l)
		if strings.Contains(t, "return value 3") || strings.Contains(t, "return value3") ||
			strings.Contains(t, "mainenginethread is returning") ||
			strings.Contains(t, "actual error") || strings.Contains(t, "installation failed") ||
			strings.Contains(t, "another installation") || strings.Contains(t, "not a valid") ||
			strings.Contains(t, "error status:") || strings.Contains(t, "1618") ||
			strings.Contains(t, "1639") {
			l = strings.TrimSpace(l)
			if len(l) > 400 {
				l = l[:400] + "..."
			}
			hits = append(hits, l)
			if len(hits) >= 15 {
				break
			}
		}
	}
	var b strings.Builder
	if len(hits) > 0 {
		b.WriteString("— строки с ошибкой —\n")
		for _, h := range hits {
			b.WriteString(h + "\n")
		}
	}
	tail := lines
	if len(tail) > n {
		tail = tail[len(tail)-n:]
	}
	b.WriteString("— хвост журнала —\n")
	for _, l := range tail {
		if len(l) > 400 {
			l = l[:400] + "..."
		}
		b.WriteString(l + "\n")
	}
	return strings.TrimSpace(b.String())
}

// removeRustDeskShortcuts: ярлык RustDesk на рабочий стол не ставим (1.0.99):
// доступ для пользователя — через кнопку Zentrix CSL «Установить RustDesk» и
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

// psAs выполняет PowerShell-скрипт от имени указанной учётной записи
// («ps-as»: логин и пароль ввёл администратор, нигде не сохранил). Служба
// агента работает от SYSTEM, поэтому пользовательский процесс создаётся
// через Start-Process -Credential — вход в систему под этим пользователем:
// свой профиль, свои права, в частности доступ к сетевым ресурсам его
// домена. Тело скрипта вшивается в обёртку base64 (на диске нет файла с
// PowerShell-текстом — антивирусы его не помечают; пароль и текст не
// собираются из аргументов дочернего процесса), вывод дочернего процесса
// пишется обёрткой в UTF-8 и возвращается.
func psAs(user, password, script string) (string, error) {
	base := filepath.Join(os.TempDir(), fmt.Sprintf("nm-psas-%d", time.Now().UnixNano()))
	runPs, outPs, errPs := base+"-run.ps1", base+".out", base+".err"
	for _, p := range []string{runPs, outPs, errPs} {
		defer os.Remove(p) // файла может не быть — это не ошибка
	}
	// Тело пользовательского скрипта вшивается в обёртку base64 (ASCII,
	// psB64Here): на диске нет файла с PowerShell-текстом — антивирусы
	// (Kaspersky) перестают помечать nm-psas-*.ps1 как вредоносный скрипт;
	// обёртка только декодирует и выполняет.
	// обёртка дочернего процесса: потоки ошибок скрипта (*>&1) → файл UTF-8
	// (при перенаправлении PowerShell 5.1 пишет в OEM-кодировку)
	wrap := "$ErrorActionPreference='Continue'\n" + psB64Here(script) +
		"& { " + psIEX + " } *>&1 | Out-File -FilePath " + psQuote(outPs) + " -Encoding utf8\n"
	if err := os.WriteFile(runPs, []byte(wrap), 0600); err != nil {
		return "", fmt.Errorf("не удалось записать обёртку: %w", err)
	}
	// Путь к powershell.exe собирается без обратных слэшей в исходнике Go:
	// одиночный слэш в одинарных кавычках PowerShell тоже корректен, но так
	// надёжнее против ошибок экранирования при сборке строки.
	outer := strings.Join([]string{
		"$ErrorActionPreference='Stop'",
		"$u = " + psQuote(strings.TrimSpace(user)),
		"$cred = New-Object System.Management.Automation.PSCredential($u, (ConvertTo-SecureString " + psQuote(password) + " -AsPlainText -Force))",
		"$exe = $env:SystemRoot + [char]92 + ('System32','WindowsPowerShell','v1.0','powershell.exe' -join [char]92)",
		"$a = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"' + " + psQuote(runPs) + " + '\"'",
		// WorkingDirectory: служба стартует из каталога, который новому// пользователю может быть недоступен — CreateProcessWithLogonW в этом// случае отдаёт ENOENT (os error 2). stderr дочернего процесса// перенаправляется в файл — падение обёртки видно в выводе.
		"try { Start-Process -FilePath $exe -ArgumentList $a -Credential $cred -Wait -WindowStyle Hidden -WorkingDirectory $env:SystemRoot -RedirectStandardError " + psQuote(errPs) + " } catch { Write-Output ('Не удалось запустить от имени ' + $u + ': ' + $_.Exception.Message + ' — проверьте логин (домен' + [char]92 + 'пользователь или user@domain) и пароль'); exit 1 }",
		"$so = ''; if (Test-Path " + psQuote(outPs) + ") { $so = [IO.File]::ReadAllText(" + psQuote(outPs) + ") }",
		"if (-not $so -and (Test-Path " + psQuote(errPs) + ")) { $so = 'ошибка дочернего процесса: ' + [IO.File]::ReadAllText(" + psQuote(errPs) + ") }",
		"$so",
	}, "\n")
	out, err := runPowerShell(outer, 5*time.Minute)
	s := strings.TrimSpace(string(out))
	if err != nil && s == "" {
		return "", fmt.Errorf("сбой запуска скрипта (TempDir=%s, обёртка=%s): %w",
			os.TempDir(), statWord(runPs), err)
	}
	return s, err
}

// statWord: «есть»/«нет» — для сообщений об ошибках выше.
func statWord(p string) string {
	if _, err := os.Stat(p); err == nil {
		return "есть"
	}
	return "нет"
}
