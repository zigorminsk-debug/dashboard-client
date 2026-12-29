package kes

// Копия скрипта в панели и exe-обёртке должна совпадать с файлом релиза,
// и скрипт обязан разбираться Windows PowerShell 5.1 (без синтаксиса
// PowerShell 7: тернарный оператор « ? :», цепочки && и || в конвейере).
import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScriptInSync(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "installer", "kes-exclusions.ps1"))
	if err != nil {
		t.Fatalf("installer/kes-exclusions.ps1: %v", err)
	}
	norm := func(s string) string { return strings.ReplaceAll(s, "\r\n", "\n") }
	if norm(string(b)) != norm(Script) {
		t.Fatal("installer/kes-exclusions.ps1 и kes.Script разошлись — перегенерируйте копию из файла")
	}
	if strings.ContainsRune(Script, '\r') {
		t.Fatal("в копии скрипта CR — перегенерируйте из файла (.gitattributes держит LF)")
	}
	if !strings.Contains(Script, "avp.com") {
		t.Fatal("в копии скрипта нет avp.com — не та версия")
	}
}

func TestScriptPowerShell51(t *testing.T) {
	// Ошибки разбора из скрина (1.0.260): тернарный оператор «? :» есть
	// только в PowerShell 7; в Windows PowerShell 5.1 он ломает весь файл.
	for _, bad := range []string{" ? ", "&&", "||"} {
		if strings.Contains(Script, bad) {
			t.Fatalf("скрипт содержит %q — в Windows PowerShell 5.1 это ошибка разбора", bad)
		}
	}
	if !strings.HasPrefix(Script, "#") {
		t.Fatal("скрипт должен начинаться с комментария (BOM добавляется при записи во временный файл)")
	}
}

// TestScriptKESMasksAndTrusted — 1.0.280: маска папки KES с «\» в конце
// («C:\dir\test» — только файл, support.kaspersky.ru/8244), старые записи без
// «\» исправляются; «Анализ поведения» (PDM:…) — только доверенное
// приложение с «Не контролировать активность приложения»; флажка «Не
// блокировать работу приложения» в KES нет.
func TestScriptKESMasksAndTrusted(t *testing.T) {
	for _, want := range []string{
		`function Get-DirMask([string]$d) { return $d.TrimEnd('\') + '\' }`,
		`$s.Node.InnerText = Get-DirMask $d`,
		`if ($t -ieq $d.TrimEnd('\')) {`,
		`$txt.IndexOf((Get-DirMask $d), [StringComparison]::OrdinalIgnoreCase)`,
		"«Не контролировать активность приложения»",
		"AppData\\Roaming\\NetMonitor",
	} {
		if !strings.Contains(Script, want) {
			t.Errorf("в скрипте нет %q", want)
		}
	}
	if strings.Contains(Script, "$mask.InnerText = $d\n") {
		t.Error("маска папки без «\\» в конце — KES считает её файлом")
	}
	if strings.Contains(Script, "Не блокировать работу приложения") {
		t.Error("такого флажка в KES нет — нужен «Не контролировать активность приложения»")
	}
	// инструкция о доверенных приложениях — всегда, когда скрипт не добавил их сам
	if !strings.Contains(Script, "if ($kesDir -and -not $kesTrustedAuto) {\n    Write-Host $trusted") {
		t.Error("инструкция о доверенных приложениях должна выводиться, если они не добавлены автоматически")
	}
}

// TestScriptKasperskyCommands — 1.0.283: команды avp.com по справке
// Kaspersky. KES: «EXPORT <профиль> <файл>» (без профиля экспорт не работает,
// support.kaspersky.ru/kes-for-windows/12.11/181299), все параметры —
// профиль «product»; домашние версии — «EXPORT <файл>»; IMPORT у KES — с
// /login и /password (12.11/181300). Пароль не попадает в журнал.
func TestScriptKasperskyCommands(t *testing.T) {
	for _, want := range []string{
		`$variants += ,@('EXPORT', 'product', $file)`,
		`$variants += ,@('EXPORT', $file)`,
		`@('HELP', 'EXPORT')`,
		`if ($kas.KES) { $a += ('/login=' + $script:kasLogin) }`,
		`$a += ('/password=' + $script:kasPass)`,
		`if ($a -like '/password=*') { $shown += '/password=***' }`,
		`(@('IMPORT', $cfg) + (Get-KasAuthArgs $kas))`,
		`(@('IMPORT', $backup) + (Get-KasAuthArgs $kas))`, // откат
		`Read-Host 'Пароль Kaspersky' -AsSecureString`,
		`([string]$v.Publisher -match 'Kaspersky')`, // KIS / Standard / Plus / Premium
		`ZentrixCSL-Kaspersky-diag.txt`,
		`Add-KasItems $l.Node $procs 'apps'`, // доверенные программы — тоже автоматически
	} {
		if !strings.Contains(Script, want) {
			t.Errorf("в скрипте нет %q", want)
		}
	}
	// старый вызов без профиля: KES его не принимает
	if strings.Contains(Script, "& $avp EXPORT $tmp") {
		t.Error("EXPORT без профиля — у KES не работает")
	}
	// в журнал диагностики пароль не пишется
	if strings.Contains(Script, "Write-KasLog ($script:kasPass") || strings.Contains(Script, "Write-KasLog $script:kasPass") {
		t.Error("пароль в журнале")
	}
	// Go raw string: обратных кавычек (экранирование PowerShell) в скрипте быть не может
	if strings.Contains(Script, "`") {
		t.Error("обратная кавычка в скрипте")
	}
}

// TestScriptFindsInstallDirs — 1.0.281: панель ставится для текущего
// пользователя (%LOCALAPPDATA%\Programs, у давних установок — папка
// «NetMonitor»), exe там, а не в Roaming. Папка установки берётся из реестра
// удаления Inno Setup — AppId в скрипте обязаны совпадать с установщиками.
func TestScriptFindsInstallDirs(t *testing.T) {
	for _, iss := range []string{"netmonitor.iss", "agent.iss"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "installer", iss))
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(b), "\n") {
			if !strings.HasPrefix(line, "AppId={{") {
				continue
			}
			id := "{" + strings.TrimSpace(strings.TrimPrefix(line, "AppId={{")) + "_is1"
			if !strings.Contains(Script, id) {
				t.Errorf("%s: AppId %s не найден в скрипте — папку установки не найти по реестру", iss, id)
			}
		}
	}
	for _, want := range []string{
		`"$env:LOCALAPPDATA\Programs\NetMonitor"`,
		`'AppData\Local\Programs\NetMonitor'`,
		`$v.InstallLocation`,
		`Get-Process -Name 'ZentrixCSL', 'NetMonitor', 'NetMonitorAgent'`,
		`Zentrix CSL-update`,
	} {
		if !strings.Contains(Script, want) {
			t.Errorf("в скрипте нет %q", want)
		}
	}
}

// TestScriptKESTrustedZone — 1.0.290: KES 12+ хранит «Исключения» в скрытом
// профиле TrustedZoneTask (settings/localExclusionRules), а не в профилях
// HELP EXPORT; проверено на KES 14.2 через runner (выгрузка, пробный импорт
// и возврат). Скрипт выгружает этот профиль, загружает его с /login /password,
// проверяет повторной выгрузкой и откатывает резервной копией.
func TestScriptKESTrustedZone(t *testing.T) {
	for _, want := range []string{
		`$a = @('EXPORT', 'TrustedZoneTask', $file)`,
		`"//*[@name='TrustedZoneTask']/*[@name='settings']/*[@name='" + $n + "']"`,
		`Get-TzNode $doc 'localExclusionRules'`,
		`$null = Add-TzEl $doc $r 'tDWORD' 'triggers' '1'`,
		`$null = Add-TzEl $doc $o 'tBOOL' 'recurse' '1'`,
		`if ($kas.KES) { $kr = Set-KesTrustedZone $kas }`,
		`if (-not $kr) { $kr = Set-KasExclusions $kas }`,
		`$imp = Invoke-Avp $kas.Avp (@('IMPORT', $cfg) + (Get-KasAuthArgs $kas))`,
		`$null = Invoke-Avp $kas.Avp (@('IMPORT', $backup) + (Get-KasAuthArgs $kas))`,
		"allowUseLocalExclusionRules",
	} {
		if !strings.Contains(Script, want) {
			t.Errorf("в скрипте нет %q", want)
		}
	}
	// TrustedZoneTask — раньше общего пути
	if strings.Index(Script, "Set-KesTrustedZone $kas }") > strings.Index(Script, "$kr = Set-KasExclusions $kas }") {
		t.Fatal("TrustedZoneTask должен пробоваться первым")
	}
}

// TestScriptAvpNoHang — 1.0.292: у владельца скрипт 1.0.291 «висел»: выгрузка
// без пароля, а KES с «Защитой паролем» ждал логин в консоли (приглашение
// перехвачено). avp.com запускается с закрытым вводом и тайм-аутом, пароль
// спрашивается до первой выгрузки «Доверенной зоны». Проверено через runner:
// без пароля — сразу «input failed», с паролем — код 0.
func TestScriptAvpNoHang(t *testing.T) {
	for _, want := range []string{
		`$psi.RedirectStandardInput = $true`,
		`$p.StandardInput.Close()`,
		`if ($p.WaitForExit($timeoutSec * 1000)) {`,
		`try { $p.Kill() } catch { }`,
		`$psi.Arguments = (@($avpArgs | ForEach-Object { Join-AvpArg $_ }) -join ' ')`,
	} {
		if !strings.Contains(Script, want) {
			t.Errorf("в скрипте нет %q", want)
		}
	}
	if strings.Contains(Script, "(& $avp @avpArgs 2>&1 | Out-String)") {
		t.Fatal("avp.com снова запускается с открытым вводом консоли — зависание на «Enter login:»")
	}
	if strings.Contains(Script, "Export-KasTz $kas $cfg $false") {
		t.Fatal("выгрузка «Доверенной зоны» без пароля — у KES с защитой паролем она не проходит")
	}
	i := strings.Index(Script, "function Set-KesTrustedZone(")
	j := strings.Index(Script[i:], "Get-KasCreds $kas")
	k := strings.Index(Script[i:], "Export-KasTz $kas $cfg $true")
	if j < 0 || k < 0 || j > k {
		t.Fatal("пароль должен спрашиваться до выгрузки «Доверенной зоны»")
	}
}
