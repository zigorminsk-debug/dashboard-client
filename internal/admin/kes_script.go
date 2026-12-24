package admin

// kesExclusionsScript — копия installer/kes-exclusions.ps1 (генерируется
// вручную из файла; тест TestKESExclusionsScriptInSync не даёт им разойтись).
// Отдаётся панелью по GET /api/kes-exclusions.ps1 (server.go): кнопка
// «⬇ Скрипт антивируса» в разделе «Безопасность» скачивает файл прямо
// из панели — без похода на GitHub (запрос владельца, 1.0.259; принцип
// установки клиента — «нажал и получил»). Тот же файл лежит в релизе
// (build.yml копирует installer/kes-exclusions.ps1 в dist).

const kesExclusionsScript = `# kes-exclusions.ps1 — исключения антивируса для Zentrix CSL (1.0.255)
#
# Зачем: Kaspersky Endpoint Security (KES) и другие антивирусы иногда
# удаляют или блокируют файлы панели и агента (вмешательство в процессы,
# съём экрана, службы) — владелец просил «чтобы не удалял программу и не
# блочил её». Скрипт:
#   1) Microsoft Defender — добавляет исключения автоматически;
#   2) Kaspersky Endpoint Security — пробует применить АВТОМАТИЧЕСКИ:
#      avp.com EXPORT конфигурации → добавление папок в «Исключения по
#      маскам» (ExcludedMasks) каждого профиля → avp.com IMPORT → повторный
#      экспорт и проверка. Если KES защищён паролем (импорт потребует его),
#      скрипт спросит пароль; если конфигурация управляется политикой KSC
#      или формат другой — честный откат к ручной инструкции (шаги + список
#      в буфер обмена). НЕ правит ничего вслепую: узлы, которых нет в
#      экспортированном конфиге, скрипт не изобретает.
#
# Запуск: PowerShell ОТ АДМИНИСТРАТОРА на машине с панелью и/или агентом
#   powershell -ExecutionPolicy Bypass -File .\kes-exclusions.ps1
# Только показать список, ничего не меняя:      -PrintOnly
# Не спрашивать подтверждение (для cmd/скриптов): -Yes

param(
    [switch]$PrintOnly,
    [switch]$Yes
)

$ErrorActionPreference = 'Continue'

# Папки и процессы программы: панель ({autopf}\Zentrix CSL, данные
# %APPDATA%\NetMonitor) и агент ({autopf}\Zentrix CSL Agent, данные
# C:\ProgramData\NetMonitorAgent). Имена файлов — как их кладёт установщик.
$dirs = @(
    "$env:ProgramFiles\Zentrix CSL",
    "${env:ProgramFiles(x86)}\Zentrix CSL",
    "$env:ProgramFiles\Zentrix CSL Agent",
    "${env:ProgramFiles(x86)}\Zentrix CSL Agent",
    "$env:APPDATA\NetMonitor",
    "$env:ProgramData\NetMonitorAgent"
) | Where-Object { $_ -and (Test-Path $_) }

$procs = @()
foreach ($d in $dirs) {
    foreach ($n in 'ZentrixCSL.exe', 'NetMonitorAgent.exe', 'NetMonitor.exe') {
        $p = Join-Path $d $n
        if (Test-Path $p) { $procs += $p }
    }
}
# Портативный запуск и автообновление держат exe рядом с данными — добавляем
# и такие копии, если найдены.
foreach ($base in "$env:APPDATA\NetMonitor", "$env:ProgramData\NetMonitorAgent") {
    if (Test-Path $base) {
        Get-ChildItem $base -Filter '*.exe' -ErrorAction SilentlyContinue |
            ForEach-Object { $procs += $_.FullName }
    }
}

Write-Host '=== Zentrix CSL: исключения для антивируса ===' -ForegroundColor Cyan
Write-Host ''
Write-Host 'Найденные папки:'
$dirs | ForEach-Object { Write-Host "  $_" }
Write-Host ''
Write-Host 'Процессы (для доверенных приложений):'
$procs | ForEach-Object { Write-Host "  $_" }

if ($dirs.Count -eq 0) {
    Write-Host ''
    Write-Host 'Папки программы не найдены — скрипт запускать на машине с панелью или агентом.' -ForegroundColor Yellow
    return
}

if ($PrintOnly) { return }

# --- Microsoft Defender: автоматически ---
$defenderOK = $false
try {
    $null = Get-MpComputerStatus -ErrorAction Stop
    $defenderOK = $true
} catch {
    Write-Host ''
    Write-Host 'Microsoft Defender не найден (активен другой антивирус) — пропуск.' -ForegroundColor DarkGray
}
if ($defenderOK) {
    Write-Host ''
    Write-Host 'Добавляю исключения в Microsoft Defender…' -ForegroundColor Cyan
    foreach ($d in $dirs) {
        Add-MpPreference -ExclusionPath $d -ErrorAction SilentlyContinue
    }
    foreach ($p in $procs) {
        Add-MpPreference -ExclusionProcess $p -ErrorAction SilentlyContinue
    }
    Write-Host 'Готово: пути и процессы добавлены в исключения Defender.' -ForegroundColor Green
}

# --- Kaspersky Endpoint Security: авто-применение (EXPORT → правка → IMPORT)
function Get-KesAvp {
    # avp.exe/avp.com: сначала реестр (у KES записан путь установки), затем папки
    $keys = @(
        'HKLM:\SOFTWARE\KasperskyLab\protected\KES\env',
        'HKLM:\SOFTWARE\WOW6432Node\KasperskyLab\protected\KES\env'
    )
    foreach ($k in $keys) {
        try {
            $v = (Get-ItemProperty -Path $k -ErrorAction Stop).InstallFolder
            if ($v -and (Test-Path (Join-Path $v 'avp.exe'))) { return $v }
        } catch { }
    }
    $roots = @("$env:ProgramFiles\Kaspersky Lab", "${env:ProgramFiles(x86)}\Kaspersky Lab")
    foreach ($r in $roots) {
        if (Test-Path $r) {
            $hit = Get-ChildItem $r -Filter 'avp.exe' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($hit) { return $hit.DirectoryName }
        }
    }
    return $null
}

function Add-KesExclusions {
    param([string]$InstallDir)

    $avp = Join-Path $InstallDir 'avp.com'
    if (-not (Test-Path $avp)) { $avp = Join-Path $InstallDir 'avp.exe' }

    Write-Host ''
    Write-Host "Kaspersky Endpoint Security: $InstallDir" -ForegroundColor Cyan
    Write-Host 'Попытка автоматического добавления исключений (экспорт конфигурации → правка → импорт)…'
    $stamp = Get-Date -Format 'yyyyMMddHHmmss'
    $tmp = Join-Path $env:TEMP "kes-excl-$stamp.xml"
    $chk = Join-Path $env:TEMP "kes-check-$stamp.xml"

    # 1) экспорт текущей конфигурации
    $out = & $avp EXPORT $tmp 2>&1
    if (-not (Test-Path $tmp) -or (Get-Item $tmp).Length -lt 64) {
        Write-Host "Экспорт конфигурации не удался: $out" -ForegroundColor Yellow
        return $false
    }

    # 2) правка XML: папки — в каждый узел «ExcludedMasks» (исключения по
    #    маскам), который есть в конфиге этой версии. Узлов, которых нет,
    #    НЕ создаём: структура конфига зависит от версии KES.
    $doc = New-Object System.Xml.XmlDocument
    $doc.PreserveWhitespace = $true
    $doc.Load($tmp)
    $nodes = @($doc.SelectNodes('//*[translate(local-name(), "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz") = "excludedmasks"]'))
    if ($nodes.Count -eq 0) {
        Write-Host 'В конфигурации этой версии KES не найден узел «ExcludedMasks» — применяю вручную (список ниже).' -ForegroundColor Yellow
        return $false
    }
    $added = 0
    foreach ($n in $nodes) {
        # образец существующего элемента — сохраняем namespace/префикс версии
        $sample = $n.SelectSingleNode('./*[translate(local-name(), "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz") = "item"]')
        $existing = @($n.ChildNodes | ForEach-Object {
            $m = $_.SelectNodes('./*') | Where-Object { $_.localName -ieq 'mask' }
            if ($m.Count -gt 0) { $m[0].InnerText.ToLowerInvariant() }
        })
        foreach ($d in $dirs) {
            if ($existing -contains $d.ToLowerInvariant()) { continue }
            if ($sample) {
                $it = $sample.CloneNode($true)
                $mask = $it.SelectNodes('./*') | Where-Object { $_.localName -ieq 'mask' } | Select-Object -First 1
                if (-not $mask) { continue }
                $mask.InnerText = $d
            } else {
                $it = $doc.CreateElement(($n.ChildNodes.Count -gt 0 ? $n.ChildNodes[0].Name : 'Item'))
                $mask = $doc.CreateElement('Mask')
                $mask.InnerText = $d
                [void]$it.AppendChild($mask)
            }
            [void]$n.AppendChild($it)
            $added++
        }
    }
    if ($added -eq 0) {
        Write-Host 'Все исключения уже есть в конфигурации KES — импорт не нужен.' -ForegroundColor Green
        Remove-Item $tmp -ErrorAction SilentlyContinue
        return $true
    }
    $doc.Save($tmp)

    # 3) импорт обратно (KES с парольной защитой потребует пароль)
    Write-Host "Добавляю $added исключений в конфигурацию KES (защита KES перезапустится)…"
    $out = (& $avp IMPORT $tmp 2>&1) -join ' '
    if ($LASTEXITCODE -ne 0 -or $out -match 'парол|password') {
        Write-Host 'KES запросил пароль защиты. Введите его (попадёт только в локальный вызов avp.com):' -ForegroundColor Yellow
        $pwd2 = Read-Host 'Пароль KES' -AsSecureString
        $plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($pwd2))
        $out = (& $avp IMPORT $tmp "/password=$plain" 2>&1) -join ' '
        $plain = $null
    }
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Импорт не удался: $out" -ForegroundColor Yellow
        Write-Host 'Частые причины: пароль (ввели неверный), конфигурация управляется политикой Kaspersky Security Center (локальный импорт перезаписывается политикой).'
        return $false
    }

    # 4) проверка: повторный экспорт должен содержать наши папки
    $ok = $false
    $out = & $avp EXPORT $chk 2>&1
    if (Test-Path $chk) {
        $txt = [IO.File]::ReadAllText($chk)
        $ok = $true
        foreach ($d in $dirs) {
            if (-not $txt.Contains($d)) { $ok = $false }
        }
    }
    Remove-Item $tmp, $chk -ErrorAction SilentlyContinue
    if ($ok) {
        Write-Host 'Готово: исключения применены и подтверждены повторным экспортом конфигурации.' -ForegroundColor Green
        Write-Host '«Доверенные приложения» (чтобы KES не блокировал сами программы) добавьте по списку процессов выше: Параметры угроз → Доверенные приложения → «Не блокировать работу приложения».'
        return $true
    }
    Write-Host 'Не удалось подтвердить исключения повторным экспортом — проверьте список в интерфейсе KES.' -ForegroundColor Yellow
    return $false
}

$kesDir = Get-KesAvp
if ($kesDir) {
    if (-not $Yes) {
        $ans = Read-Host 'Применить исключения к Kaspersky автоматически? (y/N)'
        if ($ans -notmatch '^[YyДд]') {
            Write-Host 'Автоприменение пропущено — ручная инструкция ниже.' -ForegroundColor DarkGray
            $kesDir = $null
        }
    }
    if ($kesDir -and (Add-KesExclusions -InstallDir $kesDir)) {
        return  # готово, ручная инструкция не нужна
    }
} elseif (-not $defenderOK) {
    Write-Host ''
    Write-Host 'Kaspersky Endpoint Security не найден.' -ForegroundColor DarkGray
}

# --- ручная инструкция (KES, если авто не сработал; любой другой антивирус) ---
Write-Host ''
Write-Host '=== Ручное добавление (если авто-применение не сработало или нет KES) ===' -ForegroundColor Cyan
Write-Host @"

Kaspersky Endpoint Security:
  1. KES → шестерёнка (Параметры) → «Параметры угроз и исключений» →
     «Управление параметрами» → «Исключения» → «Добавить».
     Добавьте КАЖДУЮ папку из списка выше.
  2. Там же → «Доверенные приложения» → «Добавить» → укажите приложение
     по пути из списка процессов выше, отметьте:
       - «Не проверять открытые файлы»
       - «Не блокировать работу приложения»
       - «Не наследовать ограничения родительского процесса»
  3. Проверьте «Карантин»: если файлы ZentrixCSL.exe / NetMonitorAgent.exe
     уже попали туда — «Восстановить», затем повторите исключения.
  4. Если KES управляется Kaspersky Security Center — исключения задаются
     политикой (Политика → Общие настройки → Исключения), локальные
     исключения политика может перезаписать.

Другие антивирусы: добавьте папки из списка выше в исключения сканера,
а процессы — в доверенные приложения.

Список путей скопирован в буфер обмена.
"@ -ForegroundColor White
$list = 'Исключения (папки):' + [Environment]::NewLine + ($dirs -join [Environment]::NewLine) +
    [Environment]::NewLine + [Environment]::NewLine + 'Доверенные приложения:' + [Environment]::NewLine + ($procs -join [Environment]::NewLine)
try { Set-Clipboard -Value $list } catch { Write-Host '(буфер обмена недоступен — перепишите список вручную)' }
`
