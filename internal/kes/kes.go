// Package kes держит текст kes-exclusions.ps1: одну копию используют
// панель (GET /api/kes-exclusions.ps1) и exe-обёртка cmd/kes-excl.
// Источник правды — installer/kes-exclusions.ps1; тест не даёт копии
// разойтись и не пускает синтаксис PowerShell 7 (в Windows PowerShell
// 5.1 он ломает разбор: тернарный оператор, цепочки && и ||).
package kes

const Script = `# kes-exclusions.ps1 — исключения антивируса для Zentrix CSL (1.0.280)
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
# 1.0.280: маска папки в KES — с обратной косой чертой в конце
# («C:\dir\» — все файлы папки; «C:\dir\test» — только ФАЙЛ test,
# support.kaspersky.ru/8244). До 1.0.280 скрипт писал папки без «\» — KES
# понимал их как файлы, исключение не действовало; такие записи теперь
# исправляются. «Анализ поведения» (обнаружения PDM:…) следит за
# активностью запущенной программы — для него нужен «Доверенное
# приложение» с флажком «Не контролировать активность приложения»
# (support.kaspersky.ru/kes-for-windows/12.8/123510). Формат доверенных
# приложений в экспорте KES не документирован — их скрипт не правит, а
# выводит точную инструкцию ВСЕГДА, и после успешного авто-применения.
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
$dirs = @(@(
    "$env:ProgramFiles\Zentrix CSL",
    "${env:ProgramFiles(x86)}\Zentrix CSL",
    "$env:ProgramFiles\Zentrix CSL Agent",
    "${env:ProgramFiles(x86)}\Zentrix CSL Agent",
    "$env:APPDATA\NetMonitor",
    "$env:ProgramData\NetMonitorAgent"
) | Where-Object { $_ -and (Test-Path $_) })
# Панель хранит exe и данные в профиле пользователя. Если права
# администратора выданы ДРУГОЙ учётной записью (UAC с логином админа),
# $env:APPDATA — профиль админа, а не того, кто запускает панель: берём
# папки NetMonitor всех профилей.
$usersRoot = Split-Path $env:PUBLIC -Parent
if ($usersRoot -and (Test-Path $usersRoot)) {
    foreach ($u in @(Get-ChildItem $usersRoot -Directory -ErrorAction SilentlyContinue)) {
        $nm = Join-Path $u.FullName 'AppData\Roaming\NetMonitor'
        if ((Test-Path $nm) -and ($dirs -notcontains $nm)) { $dirs += $nm }
    }
}
$dirs = @($dirs | Sort-Object -Unique)
# Маска папки для KES: «C:\dir\» (без «\» в конце KES считает путь файлом).
function Get-DirMask([string]$d) { return $d.TrimEnd('\') + '\' }

$procs = @()
foreach ($d in $dirs) {
    foreach ($n in 'ZentrixCSL.exe', 'NetMonitorAgent.exe', 'NetMonitor.exe') {
        $p = Join-Path $d $n
        if (Test-Path $p) { $procs += $p }
    }
}
# Портативный запуск и автообновление держат exe рядом с данными — добавляем
# и такие копии, если найдены.
foreach ($base in $dirs) {
    if ($base -match 'NetMonitor') {
        Get-ChildItem $base -Filter '*.exe' -ErrorAction SilentlyContinue |
            ForEach-Object { $procs += $_.FullName }
    }
}
$procs = @($procs | Sort-Object -Unique)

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
        $existing = @()
        foreach ($c in @($n.ChildNodes)) {
            if ($c.NodeType -ne [System.Xml.XmlNodeType]::Element) { continue }
            $m = @($c.SelectNodes('./*') | Where-Object { $_.localName -ieq 'mask' }) | Select-Object -First 1
            if (-not $m) { continue }
            $t = $m.InnerText.Trim()
            # запись прошлых версий скрипта — папка без «\» в конце: для KES это файл
            foreach ($d in $dirs) {
                if ($t -ieq $d.TrimEnd('\')) {
                    $m.InnerText = Get-DirMask $d
                    $t = $m.InnerText
                    $added++
                    Write-Host "Исправлена маска (была без «\» в конце — KES считал её файлом): $t"
                }
            }
            $existing += $t.ToLowerInvariant()
        }
        foreach ($d in $dirs) {
            if ($existing -contains (Get-DirMask $d).ToLowerInvariant()) { continue }
            if ($sample) {
                $it = $sample.CloneNode($true)
                $mask = $it.SelectNodes('./*') | Where-Object { $_.localName -ieq 'mask' } | Select-Object -First 1
                if (-not $mask) { continue }
                $mask.InnerText = Get-DirMask $d
            } else {
                # Тернарный оператор из PowerShell 7 тут нельзя: в Windows PowerShell 5.1 он даёт ошибку разбора
                $tag = 'Item'
                if ($n.ChildNodes.Count -gt 0) { $tag = $n.ChildNodes[0].Name }
                $it = $doc.CreateElement($tag)
                $mask = $doc.CreateElement('Mask')
                $mask.InnerText = Get-DirMask $d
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
    Write-Host "Добавляю или исправляю $added исключений в конфигурации KES (защита KES перезапустится)…"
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
            if ($txt.IndexOf((Get-DirMask $d), [StringComparison]::OrdinalIgnoreCase) -lt 0) { $ok = $false }
        }
    }
    Remove-Item $tmp, $chk -ErrorAction SilentlyContinue
    if ($ok) {
        Write-Host 'Готово: исключения папок применены и подтверждены повторным экспортом конфигурации.' -ForegroundColor Green
        return $true
    }
    Write-Host 'Не удалось подтвердить исключения повторным экспортом — проверьте список в интерфейсе KES.' -ForegroundColor Yellow
    return $false
}

$kesAuto = $false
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
        $kesAuto = $true
    }
} elseif (-not $defenderOK) {
    Write-Host ''
    Write-Host 'Kaspersky Endpoint Security не найден.' -ForegroundColor DarkGray
}

# --- «Доверенные приложения» KES: ВСЕГДА (скрипт их не правит) ---
# «Анализ поведения» (окно «подозрительное поведение», PDM:…) следит за
# активностью запущенного процесса; исключение папки из проверки файлов его
# не заменяет. Нужен флажок «Не контролировать активность приложения».
$trusted = @"

Kaspersky Endpoint Security — ДОВЕРЕННЫЕ ПРИЛОЖЕНИЯ (обязательно вручную):
  KES → Параметры → «Параметры угроз и исключений» (KES 12: «Исключения и
  типы обнаруживаемых объектов») → «Доверенные приложения» → «Добавить» →
  путь к программе из списка процессов выше. Отметьте:
    - «Не проверять открываемые файлы»
    - «Не контролировать активность приложения» — именно этот флажок
      отключает для программы «Анализ поведения» (обнаружения PDM:…),
      Защиту от эксплойтов и Предотвращение вторжений; в KES 12 —
      подпункт «Не контролировать для компонентов защиты и контроля»
    - «Не наследовать ограничения родительского процесса (приложения)»
    - «Не контролировать активность дочерних приложений»
  Добавьте КАЖДЫЙ путь из списка процессов (панель и агент).
  Если KES уже нашёл программу: НЕ нажимайте «Лечить» — откройте
  «Хранилище» / «Карантин», восстановите ZentrixCSL.exe / NetMonitorAgent.exe
  и только потом запустите программу снова.
  Если KES управляется Kaspersky Security Center — доверенные приложения и
  исключения задаются в ПОЛИТИКЕ (Политика → Общие настройки → Исключения →
  «Доверенные приложения»): локальные настройки политика запрещает или
  перезаписывает.
"@
Write-Host ''
if ($kesDir -or $kesAuto) {
    Write-Host $trusted -ForegroundColor Yellow
}
$list = 'Исключения (папки):' + [Environment]::NewLine + (($dirs | ForEach-Object { Get-DirMask $_ }) -join [Environment]::NewLine) +
    [Environment]::NewLine + [Environment]::NewLine + 'Доверенные приложения:' + [Environment]::NewLine + ($procs -join [Environment]::NewLine)
if ($kesAuto) {
    try { Set-Clipboard -Value $list; Write-Host 'Список путей скопирован в буфер обмена.' } catch { }
    return  # папки добавлены автоматически; доверенные приложения — по инструкции выше
}

# --- ручная инструкция (KES, если авто не сработал; любой другой антивирус) ---
Write-Host ''
Write-Host '=== Ручное добавление (если авто-применение не сработало или нет KES) ===' -ForegroundColor Cyan
Write-Host @"

Kaspersky Endpoint Security — ИСКЛЮЧЕНИЯ ПАПОК:
  KES → Параметры → «Параметры угроз и исключений» → «Исключения» →
  «Добавить» → «Файл или папка». Введите КАЖДУЮ папку из списка ниже
  С ОБРАТНОЙ КОСОЙ ЧЕРТОЙ В КОНЦЕ (C:\папка\ — папка; без «\» KES
  считает путь именем файла), отметьте «Включая вложенные папки» (если
  есть), компоненты защиты — «Все».
  Затем — «Доверенные приложения» (инструкция выше, если KES найден; иначе
  так же: Доверенные приложения → «Не контролировать активность приложения»).

Другие антивирусы: добавьте папки из списка ниже в исключения сканера,
а процессы — в доверенные приложения.

Список путей (ниже) скопирован в буфер обмена.
"@ -ForegroundColor White
Write-Host $list
try { Set-Clipboard -Value $list } catch { Write-Host '(буфер обмена недоступен — перепишите список вручную)' }
`
