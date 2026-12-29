// Package kes держит текст kes-exclusions.ps1: одну копию используют
// панель (GET /api/kes-exclusions.ps1) и exe-обёртка cmd/kes-excl.
// Источник правды — installer/kes-exclusions.ps1; тест не даёт копии
// разойтись и не пускает синтаксис PowerShell 7 (в Windows PowerShell
// 5.1 он ломает разбор: тернарный оператор, цепочки && и ||).
package kes

const Script = `# kes-exclusions.ps1 — исключения антивируса для Zentrix CSL (1.0.290)
#
# 1.0.290: KES 12+ (проверено на KES 14.2 / 21.3.10 через runner) хранит
# список «Исключения» из окна «Исключения и типы обнаруживаемых объектов» не
# в профилях из «avp.com HELP EXPORT» (ExcludeList профилей File_Monitoring,
# Scan_My_Computer, AMSI пуст), а в скрытом профиле TrustedZoneTask —
# settings/localExclusionRules. Скрипт выгружает именно его
# («avp.com EXPORT TrustedZoneTask <файл>»), добавляет папки и загружает
# обратно (IMPORT с /login /password). До 1.0.290 на KES 14.2 выгрузка
# «product» не удавалась, и автонастройка не работала.
#
# Зачем: Kaspersky Endpoint Security (KES) и другие антивирусы иногда
# удаляют или блокируют файлы панели и агента (вмешательство в процессы,
# съём экрана, службы) — владелец просил «чтобы не удалял программу и не
# блочил её». Скрипт:
#   1) Microsoft Defender — добавляет исключения автоматически;
#   2) Kaspersky — KES и домашние KIS / Standard / Plus / Premium (1.0.283) —
#      настраивает АВТОМАТИЧЕСКИ: avp.com EXPORT всех настроек в XML →
#      папки — в исключения, exe — в доверенные программы → avp.com IMPORT
#      (нужен пароль «Защиты паролем» Kaspersky) → повторный экспорт и
#      проверка, иначе откат резервной копией. Если не вышло — ручная
#      инструкция, список в буфер обмена и файл диагностики на рабочем столе.
#      Узлы XML, которых нет в выгрузке, скрипт не изобретает (подробно —
#      в разделе функций Kaspersky ниже).
#
# 1.0.280: маска папки в KES — с обратной косой чертой в конце
# («C:\dir\» — все файлы папки; «C:\dir\test» — только ФАЙЛ test,
# support.kaspersky.ru/8244). До 1.0.280 скрипт писал папки без «\» — KES
# понимал их как файлы, исключение не действовало; такие записи теперь
# исправляются. «Анализ поведения» (обнаружения PDM:…) следит за
# активностью запущенной программы — для него нужен «Доверенное
# приложение» с флажком «Не контролировать активность приложения»
# (support.kaspersky.ru/kes-for-windows/12.8/123510). С 1.0.283 скрипт
# добавляет и доверенные программы — копией уже существующей записи списка
# (её флажки переносятся); если список пуст — выводит инструкцию.
#
# Запуск: PowerShell ОТ АДМИНИСТРАТОРА на машине с панелью и/или агентом
#   powershell -ExecutionPolicy Bypass -File .\kes-exclusions.ps1
# Только показать список, ничего не меняя:      -PrintOnly
# Не спрашивать подтверждение (для cmd/скриптов): -Yes

param(
    [switch]$PrintOnly,
    [switch]$Yes,
    # проверка правки XML без Kaspersky (CI): файл экспорта → <файл>.out.xml
    [string]$TestXml
)

$ErrorActionPreference = 'Continue'

# Папки и процессы программы: панель ({autopf}\Zentrix CSL, данные
# %APPDATA%\NetMonitor) и агент ({autopf}\Zentrix CSL Agent, данные
# C:\ProgramData\NetMonitorAgent). Имена файлов — как их кладёт установщик.
# 1.0.281: панель ставится установщиком ДЛЯ ТЕКУЩЕГО ПОЛЬЗОВАТЕЛЯ
# (netmonitor.iss: PrivilegesRequired=lowest, {autopf} = %LOCALAPPDATA%\Programs),
# а Inno Setup при обновлении сохраняет прежнюю папку — у давних установок
# это «...\AppData\Local\Programs\NetMonitor». До 1.0.281 скрипт искал exe
# только в Program Files и Roaming. Теперь папка установки берётся из
# фактов, а не угадывается:
#   - реестр удаления Inno Setup (InstallLocation) по AppId панели и агента —
#     HKLM, HKCU и профили всех вошедших пользователей (HKEY_USERS);
#   - автозапуск панели (Run, значение «Zentrix CSL» / «NetMonitor»);
#   - запущенные процессы ZentrixCSL / NetMonitor / NetMonitorAgent;
#   - стандартные папки во всех профилях (если права администратора выданы
#     ДРУГОЙ учётной записью, $env:APPDATA и HKCU — администратора).
# Плюс папка обновления %TEMP%\Zentrix CSL-update: туда панель скачивает
# ZentrixCSL-Setup-<версия>.exe и запускает его без окна (update.go).
$dirs = @()
function Add-Dir([string]$p) {
    if (-not $p) { return }
    $p = $p.Trim().Trim('"').TrimEnd('\')
    if (-not $p) { return }
    if (-not (Test-Path -LiteralPath $p -PathType Container)) { return }
    if ($script:dirs -notcontains $p) { $script:dirs += $p }
}
function Add-ExeDir([string]$exe) {
    if (-not $exe) { return }
    $exe = $exe.Trim()
    if ($exe.StartsWith('"')) {
        $k = $exe.IndexOf('"', 1)
        if ($k -gt 1) { $exe = $exe.Substring(1, $k - 1) }
    }
    $at = $exe.ToLowerInvariant().IndexOf('.exe')
    if ($at -lt 0) { return }
    Add-Dir (Split-Path ($exe.Substring(0, $at + 4)) -Parent)
}

foreach ($d in @(
    "$env:ProgramFiles\Zentrix CSL",
    "${env:ProgramFiles(x86)}\Zentrix CSL",
    "$env:ProgramFiles\Zentrix CSL Agent",
    "${env:ProgramFiles(x86)}\Zentrix CSL Agent",
    "$env:LOCALAPPDATA\Programs\Zentrix CSL",
    "$env:LOCALAPPDATA\Programs\NetMonitor",
    "$env:APPDATA\NetMonitor",
    "$env:TEMP\Zentrix CSL-update",
    "$env:ProgramData\NetMonitorAgent"
)) { Add-Dir $d }

# стандартные папки во всех профилях
$usersRoot = Split-Path $env:PUBLIC -Parent
if ($usersRoot -and (Test-Path $usersRoot)) {
    foreach ($u in @(Get-ChildItem $usersRoot -Directory -ErrorAction SilentlyContinue)) {
        foreach ($rel in 'AppData\Local\Programs\Zentrix CSL', 'AppData\Local\Programs\NetMonitor',
                         'AppData\Roaming\NetMonitor', 'AppData\Local\Temp\Zentrix CSL-update') {
            Add-Dir (Join-Path $u.FullName $rel)
        }
    }
}

# реестр удаления Inno Setup: AppId панели и агента (installer/*.iss)
$appIds = '{6F1C2B7E-5A4D-4E8B-9C3A-2D1E0F9B8A71}_is1', '{B3E9A6D2-7C41-4F0E-8A5B-91D2C3E4F506}_is1'
$uninstRoots = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
)
$runRoots = @('HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run')
foreach ($sid in @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
    if ($sid.PSChildName -match '_Classes$') { continue }
    $uninstRoots += 'Registry::' + $sid.Name + '\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
    $runRoots += 'Registry::' + $sid.Name + '\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
}
foreach ($r in $uninstRoots) {
    foreach ($id in $appIds) {
        $v = Get-ItemProperty -Path (Join-Path $r $id) -ErrorAction SilentlyContinue
        if ($v) {
            Add-Dir $v.InstallLocation
            Add-Dir $v.'Inno Setup: App Path'
        }
    }
}
# автозапуск панели: "<путь>\ZentrixCSL.exe" --background
foreach ($r in $runRoots) {
    $v = Get-ItemProperty -Path $r -ErrorAction SilentlyContinue
    if ($v) {
        foreach ($name in 'Zentrix CSL', 'NetMonitor') {
            Add-ExeDir ([string]$v.$name)
        }
    }
}
# запущенные процессы программы (путь читается и у процессов других
# пользователей, когда скрипт запущен от администратора)
foreach ($pr in @(Get-Process -Name 'ZentrixCSL', 'NetMonitor', 'NetMonitorAgent' -ErrorAction SilentlyContinue)) {
    try { Add-ExeDir $pr.Path } catch { }
}
$dirs = @($dirs | Sort-Object -Unique)
# Маска папки для KES: «C:\dir\» (без «\» в конце KES считает путь файлом).
function Get-DirMask([string]$d) { return $d.TrimEnd('\') + '\' }

# --- Kaspersky (KES и домашние KIS / Standard / Plus / Premium): функции (1.0.283)
# Факты из справки «Лаборатории Касперского», на которых всё держится:
#   - KES: «avp.com EXPORT <профиль> <файл>» — без профиля команда не
#     работает (support.kaspersky.ru/kes-for-windows/12.11/181299); все
#     параметры — профиль «product» (support.kaspersky.ru/11336), список
#     профилей — «avp.com HELP EXPORT». Формат файла — по расширению: .xml.
#   - домашние версии: «avp.com EXPORT <файл>» (с 21.26 — только
#     администратор).
#   - IMPORT работает, ТОЛЬКО если в Kaspersky включена «Защита паролем»:
#     KES — «avp.com IMPORT <файл> /login=<имя> /password=<пароль>»
#     (support.kaspersky.ru/kes-for-windows/12.11/181300), домашние — пароль,
#     заданный в интерфейсе.
# До 1.0.283 скрипт вызывал «EXPORT <файл>» без профиля (у KES экспорт не
# удавался — автонастройка не работала НИКОГДА) и IMPORT без /login.
#
# Схема XML-экспорта Kaspersky не опубликована, поэтому имена узлов скрипт
# НЕ выдумывает: списки исключений и доверенных программ он находит по
# содержимому — узел, в названии которого есть «exclu» или «trust», с
# элементами-путями (C:\…, %переменная%\…, ?:\…). Новый элемент — копия
# уже существующего элемента этого же списка (структура той же версии
# Kaspersky), в которой заменён путь, обнулён хеш, выдан новый GUID и
# комментарий «Zentrix CSL». Перед импортом — резервная копия настроек,
# после импорта — повторный экспорт и проверка; не подтвердилось — откат
# импортом резервной копии. Всё, что видел скрипт (без паролей), — в файле
# ZentrixCSL-Kaspersky-diag.txt на рабочем столе.
$script:kasLog = New-Object System.Collections.Generic.List[string]
function Write-KasLog([string]$s) { [void]$script:kasLog.Add($s) }

function Test-PathLike([string]$v) {
    if (-not $v) { return $false }
    return ($v.Trim() -match '^(?:[A-Za-z]:\\|\?:\\|%[^%\\]+%\\|\\\\[^\\]+\\)')
}
function Get-XLabel($el) {
    $s = [string]$el.LocalName
    if ($el.Attributes) {
        foreach ($an in 'name', 'Name', 'id', 'key') {
            $a = $el.Attributes.GetNamedItem($an)
            if ($a) { $s += ' ' + $a.Value }
        }
    }
    return $s.ToLowerInvariant()
}
function Test-XLeaf($el) {
    foreach ($c in @($el.ChildNodes)) {
        if ($c -and $c.NodeType -eq [System.Xml.XmlNodeType]::Element) { return $false }
    }
    return $true
}
# Значения-пути внутри узла: атрибуты и текст листовых элементов.
function Get-PathSlots($root) {
    $res = @()
    $all = @($root)
    foreach ($e in @($root.SelectNodes('.//*'))) { $all += $e }
    foreach ($e in $all) {
        if ($e.Attributes) {
            foreach ($a in @($e.Attributes)) {
                if (Test-PathLike $a.Value) { $res += New-Object PSObject -Property @{ Node = $a; Value = $a.Value.Trim() } }
            }
        }
        if (Test-XLeaf $e) {
            $t = $e.InnerText
            if (Test-PathLike $t) { $res += New-Object PSObject -Property @{ Node = $e; Value = $t.Trim() } }
        }
    }
    return ,$res
}
# Списки «исключения» / «доверенные программы»: ближайший предок пути с
# «exclu» / «trust» в названии; элемент списка — его прямой потомок.
function Find-KasLists($doc) {
    $found = New-Object System.Collections.ArrayList
    foreach ($slot in (Get-PathSlots $doc.DocumentElement)) {
        $n = $slot.Node
        if ($n -is [System.Xml.XmlAttribute]) { $n = $n.OwnerElement }
        $p = $n.ParentNode
        while ($p -and $p.NodeType -eq [System.Xml.XmlNodeType]::Element) {
            if ((Get-XLabel $p) -match 'exclu|trust') { break }
            $p = $p.ParentNode
        }
        if (-not $p -or $p.NodeType -ne [System.Xml.XmlNodeType]::Element) { continue }
        if (-not $found.Contains($p)) { [void]$found.Add($p) }
    }
    $lists = @()
    foreach ($l in $found) {
        $vals = @()
        foreach ($s in (Get-PathSlots $l)) { $vals += $s.Value }
        $lab = Get-XLabel $l
        $exe = $vals.Count -gt 0
        foreach ($v in $vals) { if ($v -notmatch '\.exe$') { $exe = $false } }
        $kind = 'masks'
        if (($lab -match 'trust') -and ($lab -notmatch 'exclu')) { $kind = 'apps' }
        elseif ($exe -and ($lab -match 'app|proc')) { $kind = 'apps' }
        $lists += New-Object PSObject -Property @{ Node = $l; Kind = $kind; Label = $lab; Count = $vals.Count }
    }
    return ,$lists
}
function Get-XPathName($el) {
    $parts = @()
    $e = $el
    while ($e -and $e.NodeType -eq [System.Xml.XmlNodeType]::Element) {
        $parts = ,(Get-XLabel $e) + $parts
        $e = $e.ParentNode
    }
    return '/' + ($parts -join '/')
}
# Добавить пути в список: копия существующего элемента с одним путём.
function Add-KasItems($list, [string[]]$want, [string]$kind) {
    $items = @()
    foreach ($c in @($list.ChildNodes)) { if ($c -and $c.NodeType -eq [System.Xml.XmlNodeType]::Element) { $items += $c } }
    $have = @()
    $sample = $null
    $best = 100000
    foreach ($it in $items) {
        $slots = Get-PathSlots $it
        foreach ($s in $slots) {
            # запись прошлых версий скрипта — папка без «\» в конце: для KES это файл
            if ($kind -eq 'masks') {
                foreach ($d in $dirs) {
                    $t = $s.Value
                    if ($t -ieq $d.TrimEnd('\')) {
                        $s.Node.InnerText = Get-DirMask $d
                        $s.Value = Get-DirMask $d
                        $script:kasChanged++
                        Write-Host "Исправлена маска (была без «\» в конце — Kaspersky считал её файлом): $($s.Value)"
                    }
                }
            }
            $have += $s.Value.ToLowerInvariant()
        }
        if ($slots.Count -eq 1) {
            $filled = 0
            foreach ($e in @($it.SelectNodes('.//*'))) { if ((Test-XLeaf $e) -and $e.InnerText.Trim()) { $filled++ } }
            if ($filled -lt $best) { $best = $filled; $sample = $it }
        }
    }
    $added = 0
    foreach ($w in $want) {
        if ($have -contains $w.ToLowerInvariant()) { continue }
        if (-not $sample) {
            Write-KasLog ("нет образца элемента в списке " + (Get-XPathName $list))
            break
        }
        $it = $sample.CloneNode($true)
        $slots = Get-PathSlots $it
        $slots[0].Node.InnerText = $w
        $nodes = @($it)
        foreach ($e in @($it.SelectNodes('.//*'))) { $nodes += $e }
        foreach ($e in $nodes) {
            $vals = @()
            if ($e.Attributes) { foreach ($a in @($e.Attributes)) { $vals += $a } }
            if (Test-XLeaf $e) { $vals += $e }
            foreach ($x in $vals) {
                $v = [string]$x.InnerText
                # комментарий: элемент <Comment>…</Comment> или <… name="Comment" value="…"/>
                $isComment = $false
                if ($x -is [System.Xml.XmlAttribute]) {
                    $an = $x.LocalName.ToLowerInvariant()
                    $isComment = ($an -match 'comment|descr') -or (($an -eq 'value') -and ((Get-XLabel $x.OwnerElement) -match 'comment|descr'))
                } else {
                    $isComment = ((Get-XLabel $x) -match 'comment|descr') -and -not ($x.Attributes -and $x.Attributes.GetNamedItem('value'))
                }
                if ($v -match '^\{?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}?$') {
                    $g = [guid]::NewGuid().ToString()
                    if ($v.StartsWith('{')) { $g = '{' + $g + '}' }
                    if ($v -cmatch '[A-F]') { $g = $g.ToUpperInvariant() }
                    $x.InnerText = $g
                } elseif ($v -match '^[0-9A-Fa-f]{32,128}$') {
                    $x.InnerText = ''
                } elseif ($isComment -and -not (Test-PathLike $v)) {
                    $x.InnerText = 'Zentrix CSL'
                }
            }
        }
        # номер элемента (<key name="3">) — следующий за наибольшим в списке
        foreach ($an in 'name', 'Name', 'id', 'key') {
            $a = $null
            if ($it.Attributes) { $a = $it.Attributes.GetNamedItem($an) }
            if ($a -and ($a.Value -match '^\d+$')) {
                $mx = -1
                foreach ($c in @($list.ChildNodes)) {
                    if (-not $c -or $c.NodeType -ne [System.Xml.XmlNodeType]::Element -or -not $c.Attributes) { continue }
                    $ca = $c.Attributes.GetNamedItem($an)
                    if ($ca -and ($ca.Value -match '^\d+$') -and ([int64]$ca.Value -gt $mx)) { $mx = [int64]$ca.Value }
                }
                $a.Value = [string]($mx + 1)
            }
        }
        [void]$list.AppendChild($it)
        $have += $w.ToLowerInvariant()
        $added++
    }
    return $added
}
# Правка экспортированной конфигурации: папки — в исключения, exe — в
# доверенные программы. Возвращает, что сделано.
function Edit-KasConfig($doc) {
    $script:kasChanged = 0
    $r = New-Object PSObject -Property @{ Masks = 0; Apps = 0; MaskLists = 0; AppLists = 0 }
    $lists = Find-KasLists $doc
    foreach ($l in $lists) {
        Write-KasLog ("список " + $l.Kind + ": " + (Get-XPathName $l.Node) + " (путей: " + $l.Count + ")")
        if ($l.Kind -eq 'apps') {
            $r.AppLists++
            $r.Apps += Add-KasItems $l.Node $procs 'apps'
        } else {
            $r.MaskLists++
            $want = @()
            foreach ($d in $dirs) { $want += (Get-DirMask $d) }
            $r.Masks += Add-KasItems $l.Node $want 'masks'
        }
    }
    $r.Masks += $script:kasChanged
    return $r
}
# Скелет конфигурации для диагностики: пути узлов и найденные пути файлов,
# без прочих значений (пароли, ключи, хеши не попадают).
function Get-KasSkeleton($doc) {
    $seen = @{}
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($e in @($doc.SelectNodes('//*'))) {
        $p = Get-XPathName $e
        if ($p -match 'pass|pwd|hash|secret') { continue }
        if ($seen.ContainsKey($p)) { $seen[$p]++; continue }
        $seen[$p] = 1
        if ($out.Count -lt 600) { [void]$out.Add($p) }
    }
    foreach ($s in (Get-PathSlots $doc.DocumentElement)) {
        $n = $s.Node
        if ($n -is [System.Xml.XmlAttribute]) { $n = $n.OwnerElement }
        if ($out.Count -lt 900) { [void]$out.Add('ПУТЬ ' + (Get-XPathName $n) + ' = ' + $s.Value) }
    }
    return $out
}

# --- KES 12+: «Доверенная зона» — профиль TrustedZoneTask (1.0.290) ---
# Устройство проверено на KES 14.2 выгрузкой (имена и типы узлов) и пробным
# импортом с возвратом: запись списка localExclusionRules —
#   <key name="0000">
#     <key name="object"> LockedFields, MandatoriedFields (tBINARY, нули),
#       mask (tSTRING: «C:\dir\» — папка), recurse (tBOOL) </key>
#     <key name="taskList"/> (пусто — для всех компонентов защиты)
#     LockedFields, MandatoriedFields, enable (tBOOL), triggers (tDWORD 1),
#     description, verdictMask, verdictPath (tSTRING), scope (tDWORD 0),
#     hashType (tDWORD 0), hashData, groupId (tSTRING)
#   </key>
# — так выглядят записи, которые владелец добавил в окне KES. Если в списке
# уже есть запись, новая — её копия (структура этой версии KES), иначе —
# запись по этому образцу.
$script:tzZero = '00000000000000000000000000000000'
function Get-TzNode($doc, [string]$n) {
    return $doc.SelectSingleNode("//*[@name='TrustedZoneTask']/*[@name='settings']/*[@name='" + $n + "']")
}
function Get-TzItems($list) {
    $items = @()
    if (-not $list) { return ,$items }
    foreach ($c in @($list.ChildNodes)) { if ($c -and $c.NodeType -eq [System.Xml.XmlNodeType]::Element) { $items += $c } }
    return ,$items
}
function Get-TzMask($rec) {
    $e = $rec.SelectSingleNode("*[@name='object']/*[@name='mask']")
    if ($e) { return $e.InnerText }
    return ''
}
function Get-TzMasks($doc) {
    $res = @()
    foreach ($it in (Get-TzItems (Get-TzNode $doc 'localExclusionRules'))) { $res += (Get-TzMask $it).ToLowerInvariant() }
    return ,$res
}
function Add-TzEl($doc, $parent, [string]$type, [string]$name, [string]$text) {
    $e = $doc.CreateElement($type)
    $e.SetAttribute('name', $name)
    if ($type -ne 'key') { $e.InnerText = $text }
    [void]$parent.AppendChild($e)
    return $e
}
function New-TzRule($doc) {
    $r = $doc.CreateElement('key')
    $o = Add-TzEl $doc $r 'key' 'object' ''
    $null = Add-TzEl $doc $o 'tBINARY' 'LockedFields' $script:tzZero
    $null = Add-TzEl $doc $o 'tBINARY' 'MandatoriedFields' $script:tzZero
    $null = Add-TzEl $doc $o 'tSTRING' 'mask' ''
    $null = Add-TzEl $doc $o 'tBOOL' 'recurse' '1'
    $null = Add-TzEl $doc $r 'key' 'taskList' ''
    $null = Add-TzEl $doc $r 'tBINARY' 'LockedFields' $script:tzZero
    $null = Add-TzEl $doc $r 'tBINARY' 'MandatoriedFields' $script:tzZero
    $null = Add-TzEl $doc $r 'tBOOL' 'enable' '1'
    $null = Add-TzEl $doc $r 'tDWORD' 'triggers' '1'
    foreach ($n in 'description', 'verdictMask', 'verdictPath') { $null = Add-TzEl $doc $r 'tSTRING' $n '' }
    $null = Add-TzEl $doc $r 'tDWORD' 'scope' '0'
    $null = Add-TzEl $doc $r 'tDWORD' 'hashType' '0'
    foreach ($n in 'hashData', 'groupId') { $null = Add-TzEl $doc $r 'tSTRING' $n '' }
    return $r
}
function Set-TzField($rec, [string]$path, [string]$v) {
    $e = $rec.SelectSingleNode($path)
    if ($e) { $e.InnerText = $v }
}
# Правка выгрузки TrustedZoneTask: папки — в localExclusionRules; exe — в
# localTrustedAppRules, только копией уже существующей записи (её флажки
# «Не контролировать активность…»), образца пустого списка у нас нет.
function Edit-TzConfig($doc, [string[]]$want) {
    $r = New-Object PSObject -Property @{ Found = $false; Allowed = $true; Added = 0; Fixed = 0; Apps = 0; AppList = $false; Before = 0 }
    $list = Get-TzNode $doc 'localExclusionRules'
    if (-not $list) { return $r }
    $r.Found = $true
    $al = Get-TzNode $doc 'allowUseLocalExclusionRules'
    if ($al -and ($al.InnerText.Trim() -eq '0')) { $r.Allowed = $false }
    $items = Get-TzItems $list
    $r.Before = $items.Count
    $have = @()
    $width = 4
    $max = -1
    foreach ($it in $items) {
        $nm = $it.GetAttribute('name')
        if ($nm -match '^\d+$') {
            if ($nm.Length -gt $width) { $width = $nm.Length }
            if ([int64]$nm -gt $max) { $max = [int64]$nm }
        }
        $m = Get-TzMask $it
        # запись прошлых версий скрипта или ручная — папка без «\» в конце (для KES это файл)
        foreach ($d in $dirs) {
            if ($m -and ($m -ieq $d.TrimEnd('\'))) {
                Set-TzField $it "*[@name='object']/*[@name='mask']" (Get-DirMask $d)
                Set-TzField $it "*[@name='object']/*[@name='recurse']" '1'
                $m = Get-DirMask $d
                $r.Fixed++
                Write-Host "Исправлена маска (была без «\» в конце — Kaspersky считал её файлом): $m"
            }
        }
        $have += $m.ToLowerInvariant()
    }
    $sample = $null
    foreach ($it in $items) { if ($it.SelectSingleNode("*[@name='object']/*[@name='mask']")) { $sample = $it; break } }
    foreach ($w in $want) {
        if ($have -contains $w.ToLowerInvariant()) { continue }
        if ($sample) {
            $rec = $sample.CloneNode($true)
            # копия — для всех компонентов и без хеша/вердикта образца
            $tl = $rec.SelectSingleNode("*[@name='taskList']")
            if ($tl) { $tl.RemoveAll(); $tl.SetAttribute('name', 'taskList') }
            foreach ($n in 'description', 'verdictMask', 'verdictPath', 'hashData', 'groupId') { Set-TzField $rec ("*[@name='" + $n + "']") '' }
            Set-TzField $rec "*[@name='hashType']" '0'
        } else {
            $rec = New-TzRule $doc
        }
        $max++
        $rec.SetAttribute('name', ([string]$max).PadLeft($width, '0'))
        Set-TzField $rec "*[@name='object']/*[@name='mask']" $w
        Set-TzField $rec "*[@name='object']/*[@name='recurse']" '1'
        Set-TzField $rec "*[@name='enable']" '1'
        Set-TzField $rec "*[@name='description']" 'Zentrix CSL'
        [void]$list.AppendChild($rec)
        $have += $w.ToLowerInvariant()
        $r.Added++
    }
    $apps = Get-TzNode $doc 'localTrustedAppRules'
    if ($apps -and ((Get-TzItems $apps).Count -gt 0)) {
        $r.AppList = $true
        $r.Apps = Add-KasItems $apps $procs 'apps'
    }
    Write-KasLog ('TrustedZoneTask: записей исключений было ' + $r.Before + ', добавлено ' + $r.Added + ', исправлено ' + $r.Fixed + '; доверенных программ в списке ' + (Get-TzItems $apps).Count + ', добавлено ' + $r.Apps + '; локальные исключения разрешены: ' + $r.Allowed)
    return $r
}

# Программы для «Доверенных приложений»: exe панели и агента во всех
# найденных папках (unins000.exe и прочее — не нужно).
$procs = @()
foreach ($d in $dirs) {
    foreach ($n in 'ZentrixCSL.exe', 'NetMonitorAgent.exe', 'NetMonitor.exe') {
        $p = Join-Path $d $n
        if (Test-Path -LiteralPath $p) { $procs += $p }
    }
}
$procs = @($procs | Sort-Object -Unique)

if ($TestXml) {
    $dirs = @('C:\Program Files\Zentrix CSL Agent', 'C:\Users\u\AppData\Local\Programs\NetMonitor')
    $procs = @('C:\Program Files\Zentrix CSL Agent\NetMonitorAgent.exe', 'C:\Users\u\AppData\Local\Programs\NetMonitor\ZentrixCSL.exe')
    $doc = New-Object System.Xml.XmlDocument
    $doc.PreserveWhitespace = $true
    $doc.Load($TestXml)
    if (Get-TzNode $doc 'localExclusionRules') {
        $want = @()
        foreach ($d in $dirs) { $want += (Get-DirMask $d) }
        $tz = Edit-TzConfig $doc $want
        $doc.Save($TestXml + '.out.xml')
        Write-Host ('TestXml TrustedZoneTask: было ' + $tz.Before + ', добавлено ' + $tz.Added + ', исправлено ' + $tz.Fixed + ', доверенных +' + $tz.Apps + ', разрешено ' + $tz.Allowed)
        exit 0
    }
    $tr = Edit-KasConfig $doc
    $doc.Save($TestXml + '.out.xml')
    Write-Host ('TestXml: списков исключений ' + $tr.MaskLists + ', доверенных ' + $tr.AppLists + '; добавлено ' + $tr.Masks + ' / ' + $tr.Apps)
    $script:kasLog | ForEach-Object { Write-Host $_ }
    exit 0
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

# --- Kaspersky: поиск установки (KES и домашние версии) ---
function Get-KasInstall {
    # 1) реестр KES (путь установки), 2) записи «Программы и компоненты»
    # издателя Kaspersky, 3) папки Kaspersky Lab. Нужен avp.com.
    $cand = @()
    foreach ($k in 'HKLM:\SOFTWARE\KasperskyLab\protected\KES\env', 'HKLM:\SOFTWARE\WOW6432Node\KasperskyLab\protected\KES\env') {
        try {
            $v = (Get-ItemProperty -Path $k -ErrorAction Stop).InstallFolder
            if ($v) { $cand += New-Object PSObject -Property @{ Dir = $v; Name = 'Kaspersky Endpoint Security' } }
        } catch { }
    }
    foreach ($r in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall') {
        foreach ($k in @(Get-ChildItem $r -ErrorAction SilentlyContinue)) {
            $v = Get-ItemProperty -Path $k.PSPath -ErrorAction SilentlyContinue
            if (-not $v) { continue }
            if (([string]$v.Publisher -match 'Kaspersky') -and $v.InstallLocation) {
                $cand += New-Object PSObject -Property @{ Dir = [string]$v.InstallLocation; Name = [string]$v.DisplayName }
            }
        }
    }
    foreach ($root in @("$env:ProgramFiles\Kaspersky Lab", "${env:ProgramFiles(x86)}\Kaspersky Lab")) {
        if (Test-Path $root) {
            foreach ($hit in @(Get-ChildItem $root -Filter 'avp.com' -Recurse -ErrorAction SilentlyContinue)) {
                $cand += New-Object PSObject -Property @{ Dir = $hit.DirectoryName; Name = (Split-Path $hit.DirectoryName -Leaf) }
            }
        }
    }
    foreach ($c in $cand) {
        $d = $c.Dir.Trim().Trim('"').TrimEnd('\')
        $avp = Join-Path $d 'avp.com'
        if (-not (Test-Path -LiteralPath $avp)) { continue }
        $name = $c.Name
        if (-not $name) { $name = Split-Path $d -Leaf }
        $kes = ($name -match 'Endpoint') -or ((Split-Path $d -Leaf) -match '^KES|Endpoint')
        $ver = ''
        try { $ver = (Get-Item -LiteralPath (Join-Path $d 'avp.exe')).VersionInfo.ProductVersion } catch { }
        return New-Object PSObject -Property @{ Dir = $d; Avp = $avp; Name = $name; KES = $kes; Version = $ver }
    }
    return $null
}

# Вызов avp.com: вывод и код возврата; пароль в журнал не пишется.
# 1.0.292: avp.com запускается с ЗАКРЫТЫМ вводом и ограничением по времени.
# KES с «Защитой паролем», вызванный без /login /password, спрашивает логин в
# консоли («Enter login:») и ждёт; вывод перехвачен — приглашения не видно, и
# скрипт «висел без движения» (KES 14.2, 1.0.291). С закрытым вводом avp.com
# сразу завершается ошибкой («input failed»), зависшая команда снимается по
# тайм-ауту. Аргументы собираются по правилам командной строки Windows (пароль
# с пробелами, кавычками и «\» передаётся как есть).
function Join-AvpArg([string]$a) {
    if ($a -ne '' -and $a -notmatch '[\s"]') { return $a }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $bs = 0
    foreach ($ch in $a.ToCharArray()) {
        if ($ch -eq [char]92) { $bs++; continue }
        if ($ch -eq [char]34) { [void]$sb.Append([string]([char]92) * ($bs * 2 + 1)); [void]$sb.Append('"'); $bs = 0; continue }
        if ($bs -gt 0) { [void]$sb.Append([string]([char]92) * $bs); $bs = 0 }
        [void]$sb.Append($ch)
    }
    [void]$sb.Append([string]([char]92) * ($bs * 2))
    [void]$sb.Append('"')
    return $sb.ToString()
}
function Invoke-Avp([string]$avp, [string[]]$avpArgs, [int]$timeoutSec = 180) {
    $out = ''
    $code = -1
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $avp
        $psi.Arguments = (@($avpArgs | ForEach-Object { Join-AvpArg $_ }) -join ' ')
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardInput = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        try {
            $enc = [System.Text.Encoding]::GetEncoding([Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage)
            $psi.StandardOutputEncoding = $enc
            $psi.StandardErrorEncoding = $enc
        } catch { }
        $p = [System.Diagnostics.Process]::Start($psi)
        $p.StandardInput.Close()
        $so = $p.StandardOutput.ReadToEndAsync()
        $se = $p.StandardError.ReadToEndAsync()
        if ($p.WaitForExit($timeoutSec * 1000)) {
            $p.WaitForExit()
            $code = $p.ExitCode
        } else {
            try { $p.Kill() } catch { }
            $out = 'avp.com не ответил за ' + $timeoutSec + ' с — команда снята' + [Environment]::NewLine
        }
        $out += $so.Result + $se.Result
    } catch {
        $out = 'avp.com не запустился: ' + $_.Exception.Message
    }
    $shown = @()
    foreach ($a in $avpArgs) {
        if ($a -like '/password=*') { $shown += '/password=***' } else { $shown += $a }
    }
    Write-KasLog ('> avp.com ' + ($shown -join ' ') + '  [код ' + $code + ']')
    foreach ($line in ($out -split '\r?\n')) { if ($line.Trim()) { Write-KasLog ('  ' + $line.TrimEnd()) } }
    return New-Object PSObject -Property @{ Out = $out; Code = $code }
}

function Get-KasCreds($kas) {
    if ($script:kasPassSet) { return }
    Write-Host ''
    Write-Host 'Импорт настроек Kaspersky разрешён только с паролем «Защиты паролем» Kaspersky.' -ForegroundColor Yellow
    Write-Host 'Пароль используется только в локальном вызове avp.com и нигде не сохраняется.'
    $script:kasLogin = ''
    if ($kas.KES) {
        $l = Read-Host 'Имя пользователя Защиты паролем KES (Enter — KLAdmin)'
        if (-not $l) { $l = 'KLAdmin' }
        $script:kasLogin = $l
    }
    $sec = Read-Host 'Пароль Kaspersky' -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    $script:kasPass = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    $script:kasPassSet = $true
}
function Get-KasAuthArgs($kas) {
    $a = @()
    if ($kas.KES) { $a += ('/login=' + $script:kasLogin) }
    $a += ('/password=' + $script:kasPass)
    return ,$a
}

# Экспорт всех настроек в XML: какой вариант команды сработал, такой и
# используется для проверки после импорта.
function Export-KasConfig($kas, [string]$file) {
    $variants = @()
    if ($kas.KES) { $variants += ,@('EXPORT', 'product', $file) }
    $variants += ,@('EXPORT', $file)
    if (-not $kas.KES) { $variants += ,@('EXPORT', 'product', $file) }
    # профили со списками исключений из «HELP EXPORT», если «product» нет
    $help = Invoke-Avp $kas.Avp @('HELP', 'EXPORT')
    foreach ($m in [regex]::Matches($help.Out, '(?im)^\s*([A-Za-z][A-Za-z0-9_.-]*(?:exclu|trust)[A-Za-z0-9_.-]*)\b')) {
        $variants += ,@('EXPORT', $m.Groups[1].Value, $file)
    }
    foreach ($v in $variants) {
        Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue
        $r = Invoke-Avp $kas.Avp $v
        if ((Test-Path -LiteralPath $file) -and ((Get-Item -LiteralPath $file).Length -gt 64)) {
            try {
                $x = New-Object System.Xml.XmlDocument
                $x.Load($file)
                return ,$v
            } catch {
                Write-KasLog ('  файл не XML: ' + $_.Exception.Message)
            }
        }
    }
    return $null
}

# KES 12+: исключения через профиль TrustedZoneTask (1.0.290). Возвращает
# $null, если этот способ неприменим (профиль не выгружается или в нём нет
# списка) — тогда работает общий путь Set-KasExclusions.
function Export-KasTz($kas, [string]$file, [bool]$auth) {
    Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue
    $a = @('EXPORT', 'TrustedZoneTask', $file)
    if ($auth) { $a += Get-KasAuthArgs $kas }
    $null = Invoke-Avp $kas.Avp $a
    if (-not (Test-Path -LiteralPath $file)) { return $null }
    $x = New-Object System.Xml.XmlDocument
    $x.PreserveWhitespace = $true
    try { $x.Load($file) } catch { Write-KasLog ('TrustedZoneTask: не XML — ' + $_.Exception.Message); return $null }
    if (-not (Get-TzNode $x 'localExclusionRules')) { Write-KasLog 'TrustedZoneTask: нет settings/localExclusionRules'; return $null }
    return $x
}
function Set-KesTrustedZone($kas) {
    Write-Host ''
    Write-Host ("Kaspersky: " + $kas.Name + " " + $kas.Version + " — " + $kas.Dir) -ForegroundColor Cyan
    Write-Host 'Автонастройка KES: выгрузка «Доверенной зоны» (TrustedZoneTask) → исключения → загрузка → проверка…'
    Write-KasLog ('Kaspersky: ' + $kas.Name + ' ' + $kas.Version + ' (KES) ' + $kas.Dir + ' — TrustedZoneTask')
    $work = Join-Path $env:ProgramData 'ZentrixCSL-Kaspersky'
    New-Item -ItemType Directory -Path $work -Force -ErrorAction SilentlyContinue | Out-Null
    $stamp = Get-Date -Format 'yyyyMMddHHmmss'
    $cfg = Join-Path $work "tz-settings-$stamp.xml"
    $backup = Join-Path $work "tz-backup-$stamp.xml"
    $chk = Join-Path $work "tz-check-$stamp.xml"
    $res = New-Object PSObject -Property @{ Masks = $false; Apps = $false }
    # 1.0.292: пароль — сразу. Без него KES с «Защитой паролем» выгрузку не
    # отдаёт, а загрузка (IMPORT) без него невозможна в любом случае.
    Get-KasCreds $kas
    Write-Host 'Выгрузка «Доверенной зоны»…'
    $doc = Export-KasTz $kas $cfg $true
    if (-not $doc) {
        Write-Host 'KES не выгрузил «Доверенную зону» с этим паролем (код 3 «Cannot write to file, no permission» — неверное имя или пароль). Подробности — в файле диагностики.' -ForegroundColor Yellow
    }
    if (-not $doc) { Write-KasLog 'TrustedZoneTask не выгружен — общий способ'; return $null }
    Copy-Item -LiteralPath $cfg -Destination $backup -Force
    $masks0 = Get-TzMasks $doc
    $want = @()
    foreach ($d in $dirs) { $want += (Get-DirMask $d) }
    $r = Edit-TzConfig $doc $want
    if (-not $r.Allowed) {
        Write-Host 'Политика Kaspersky Security Center запрещает локальные исключения (allowUseLocalExclusionRules = 0) — исключения нужно добавить в ПОЛИТИКУ KSC.' -ForegroundColor Yellow
        return $res
    }
    if (($r.Added + $r.Fixed + $r.Apps) -eq 0) {
        Write-Host 'Все папки уже в исключениях Kaspersky — загрузка не нужна.' -ForegroundColor Green
        Remove-Item -LiteralPath $cfg, $backup -ErrorAction SilentlyContinue
        $res.Masks = $true
        $res.Apps = $r.AppList
        return $res
    }
    $doc.Save($cfg)
    Get-KasCreds $kas
    Write-Host ("Загрузка: исключений папок +" + $r.Added + ", исправлено " + $r.Fixed + ", доверенных программ +" + $r.Apps + "…")
    $imp = Invoke-Avp $kas.Avp (@('IMPORT', $cfg) + (Get-KasAuthArgs $kas))
    if ($imp.Code -ne 0) {
        Write-Host ("Загрузка не удалась (код " + $imp.Code + "): " + $imp.Out.Trim()) -ForegroundColor Yellow
        Write-Host 'Причины: не включена «Защита паролем» (Настройки → Интерфейс → Защита паролем), неверное имя или пароль (код 3 — «Cannot write to file, no permission»), настройки закрыты политикой Kaspersky Security Center.'
        return $res
    }
    # проверка повторной выгрузкой: все папки на месте, прежние записи не пропали
    $x2 = Export-KasTz $kas $chk $true
    $ok = $false
    if ($x2) {
        $m2 = Get-TzMasks $x2
        $ok = $true
        foreach ($w in $want) { if ($m2 -notcontains $w.ToLowerInvariant()) { $ok = $false; Write-KasLog ('нет после загрузки: ' + $w) } }
        foreach ($m in $masks0) {
            $fixedOld = $false
            foreach ($d in $dirs) { if ($m -ieq $d.TrimEnd('\')) { $fixedOld = $true } }
            if (-not $fixedOld -and ($m2 -notcontains $m)) { $ok = $false; Write-KasLog 'после загрузки пропала прежняя запись' }
        }
        if ($r.Apps -gt 0) {
            $txt = [IO.File]::ReadAllText($chk)
            foreach ($p in $procs) { if ($txt.IndexOf($p, [StringComparison]::OrdinalIgnoreCase) -lt 0) { $ok = $false; Write-KasLog ('нет после загрузки: ' + $p) } }
        }
    }
    if (-not $ok) {
        Write-Host 'Повторная выгрузка не подтвердила изменения — возвращаю прежние настройки Kaspersky…' -ForegroundColor Yellow
        $null = Invoke-Avp $kas.Avp (@('IMPORT', $backup) + (Get-KasAuthArgs $kas))
        return $res
    }
    Remove-Item -LiteralPath $cfg, $chk -ErrorAction SilentlyContinue
    Write-Host ("Готово: исключения KES подтверждены повторной выгрузкой («Всего исключений» в окне KES: " + $m2.Count + "). Резервная копия прежних настроек: " + $backup) -ForegroundColor Green
    $res.Masks = $true
    $res.Apps = $r.AppList
    return $res
}

function Set-KasExclusions($kas) {
    Write-Host ''
    Write-Host ("Kaspersky: " + $kas.Name + " " + $kas.Version + " — " + $kas.Dir) -ForegroundColor Cyan
    Write-Host 'Автонастройка: экспорт настроек → исключения и доверенные программы → импорт → проверка…'
    Write-KasLog ('Kaspersky: ' + $kas.Name + ' ' + $kas.Version + ' (KES: ' + $kas.KES + ') ' + $kas.Dir)
    $work = Join-Path $env:ProgramData 'ZentrixCSL-Kaspersky'
    New-Item -ItemType Directory -Path $work -Force -ErrorAction SilentlyContinue | Out-Null
    $stamp = Get-Date -Format 'yyyyMMddHHmmss'
    $cfg = Join-Path $work "settings-$stamp.xml"
    $backup = Join-Path $work "backup-$stamp.xml"
    $chk = Join-Path $work "check-$stamp.xml"
    $res = New-Object PSObject -Property @{ Masks = $false; Apps = $false }

    # 1) экспорт
    $exp = Export-KasConfig $kas $cfg
    $expAuth = $false
    if (-not $exp) {
        # экспорт тоже может быть под паролем
        Get-KasCreds $kas
        foreach ($v in @(@('EXPORT', 'product', $cfg), @('EXPORT', $cfg))) {
            $r = Invoke-Avp $kas.Avp ($v + (Get-KasAuthArgs $kas))
            if ((Test-Path -LiteralPath $cfg) -and ((Get-Item -LiteralPath $cfg).Length -gt 64)) { $exp = $v; $expAuth = $true; break }
        }
    }
    if (-not $exp) {
        Write-Host 'Kaspersky не выгрузил настройки (avp.com EXPORT) — подробности в файле диагностики.' -ForegroundColor Yellow
        return $res
    }
    Copy-Item -LiteralPath $cfg -Destination $backup -Force
    $doc = New-Object System.Xml.XmlDocument
    $doc.PreserveWhitespace = $true
    try {
        $doc.Load($cfg)
    } catch {
        Write-KasLog ('выгрузка не XML: ' + $_.Exception.Message)
        Write-Host 'Kaspersky выгрузил настройки не в XML — автонастройка невозможна (подробности в файле диагностики).' -ForegroundColor Yellow
        return $res
    }
    foreach ($line in (Get-KasSkeleton $doc)) { Write-KasLog ('  ' + $line) }

    # 2) правка
    $r = Edit-KasConfig $doc
    Write-KasLog ('найдено списков: исключения ' + $r.MaskLists + ', доверенные ' + $r.AppLists + '; добавлено: ' + $r.Masks + ' / ' + $r.Apps)
    if (($r.MaskLists + $r.AppLists) -eq 0) {
        Write-Host 'В выгруженных настройках не найдено списков исключений и доверенных программ (их структура в этой версии другая или списки пусты).' -ForegroundColor Yellow
        return $res
    }
    if (($r.Masks + $r.Apps) -eq 0) {
        Write-Host 'Всё уже есть в настройках Kaspersky — импорт не нужен.' -ForegroundColor Green
        $res.Masks = $r.MaskLists -gt 0
        $res.Apps = $r.AppLists -gt 0
        Remove-Item -LiteralPath $cfg, $backup -ErrorAction SilentlyContinue
        return $res
    }
    $doc.Save($cfg)

    # 3) импорт (только с паролем Защиты паролем)
    Get-KasCreds $kas
    Write-Host ("Импорт: исключений папок +" + $r.Masks + ", доверенных программ +" + $r.Apps + " (защита Kaspersky применит настройки)…")
    $imp = Invoke-Avp $kas.Avp (@('IMPORT', $cfg) + (Get-KasAuthArgs $kas))
    if ($imp.Code -ne 0) {
        Write-Host ("Импорт не удался (код " + $imp.Code + "): " + $imp.Out.Trim()) -ForegroundColor Yellow
        Write-Host 'Причины: не включена «Защита паролем» (включите: Настройки → Интерфейс → Защита паролем, задайте пароль и запустите скрипт снова), неверное имя или пароль, настройки закрыты политикой Kaspersky Security Center.'
        return $res
    }

    # 4) проверка повторным экспортом; не подтвердилось — откат
    $v2 = @()
    foreach ($a in $exp) { if ($a -eq $cfg) { $v2 += $chk } else { $v2 += $a } }
    if ($expAuth) { $v2 += Get-KasAuthArgs $kas }
    $null = Invoke-Avp $kas.Avp $v2
    $ok = $false
    if (Test-Path -LiteralPath $chk) {
        $txt = [IO.File]::ReadAllText($chk)
        $ok = $true
        if ($r.MaskLists -gt 0) {
            foreach ($d in $dirs) {
                if ($txt.IndexOf((Get-DirMask $d), [StringComparison]::OrdinalIgnoreCase) -lt 0) { $ok = $false; Write-KasLog ('нет после импорта: ' + (Get-DirMask $d)) }
            }
        }
        if ($r.AppLists -gt 0) {
            foreach ($p in $procs) {
                if ($txt.IndexOf($p, [StringComparison]::OrdinalIgnoreCase) -lt 0) { $ok = $false; Write-KasLog ('нет после импорта: ' + $p) }
            }
        }
    }
    if (-not $ok) {
        Write-Host 'Повторный экспорт не подтвердил изменения — возвращаю прежние настройки Kaspersky (резервная копия)…' -ForegroundColor Yellow
        $null = Invoke-Avp $kas.Avp (@('IMPORT', $backup) + (Get-KasAuthArgs $kas))
        return $res
    }
    Remove-Item -LiteralPath $cfg, $chk -ErrorAction SilentlyContinue
    Write-Host ("Готово: подтверждено повторным экспортом. Резервная копия прежних настроек: " + $backup) -ForegroundColor Green
    $res.Masks = $r.MaskLists -gt 0
    $res.Apps = $r.AppLists -gt 0
    return $res
}

$kesAuto = $false
$kesTrustedAuto = $false
$kas = Get-KasInstall
$kesDir = $null
if ($kas) {
    $kesDir = $kas.Dir
    $go = $true
    if (-not $Yes) {
        $ans = Read-Host 'Настроить Kaspersky автоматически? (Y/n)'
        if ($ans -match '^[NnНн]') {
            Write-Host 'Автонастройка пропущена — ручная инструкция ниже.' -ForegroundColor DarkGray
            $go = $false
        }
    }
    if ($go) {
        $kr = $null
        if ($kas.KES) { $kr = Set-KesTrustedZone $kas }
        if (-not $kr) { $kr = Set-KasExclusions $kas }
        $kesAuto = $kr.Masks
        $kesTrustedAuto = $kr.Apps
        $script:kasPass = $null
        $diag = Join-Path ([Environment]::GetFolderPath('Desktop')) 'ZentrixCSL-Kaspersky-diag.txt'
        try {
            $head = @('Zentrix CSL — диагностика автонастройки Kaspersky ' + (Get-Date -Format 'dd.MM.yyyy HH:mm'),
                ('исключения папок: ' + $kesAuto + '; доверенные программы: ' + $kesTrustedAuto), '')
            [IO.File]::WriteAllLines($diag, [string[]]($head + $script:kasLog), (New-Object Text.UTF8Encoding $true))
            if (-not ($kesAuto -and $kesTrustedAuto)) {
                Write-Host ("Файл диагностики (пришлите его разработчику, паролей в нём нет): " + $diag) -ForegroundColor Yellow
            }
        } catch { }
    }
} elseif (-not $defenderOK) {
    Write-Host ''
    Write-Host 'Kaspersky (avp.com) не найден.' -ForegroundColor DarkGray
}

# --- «Доверенные приложения» KES: ВСЕГДА (скрипт их не правит) ---
# «Анализ поведения» (окно «подозрительное поведение», PDM:…) следит за
# активностью запущенного процесса; исключение папки из проверки файлов его
# не заменяет. Нужен флажок «Не контролировать активность приложения».
$trusted = @"

Kaspersky — ДОВЕРЕННЫЕ ПРИЛОЖЕНИЯ (скрипт не смог добавить их сам):
  KES → Параметры → «Параметры угроз и исключений» (KES 12: «Исключения и
  типы обнаруживаемых объектов») → «Доверенные приложения» → «Добавить» →
  путь к программе из списка процессов выше.
  KIS / Standard / Plus / Premium → Настройки → «Параметры безопасности» →
  «Угрозы и исключения» → «Указать доверенные программы» → «Добавить».
  Если в списке уже есть хотя бы одна программа, следующий запуск скрипта
  добавит остальные сам (новая запись — копия существующей). Отметьте:
    - «Не проверять открываемые файлы»
    - «Не контролировать активность приложения» — именно этот флажок
      отключает для программы «Анализ поведения» (обнаружения PDM:…),
      Защиту от эксплойтов и Предотвращение вторжений; в KES 12 —
      подпункт «Не контролировать для компонентов защиты и контроля»
    - «Не наследовать ограничения родительского процесса (приложения)»
    - «Не контролировать активность дочерних приложений»
  Добавьте КАЖДЫЙ путь из списка процессов (панель и агент).
  Обновление панели: она скачивает ZentrixCSL-Setup-<версия>.exe в папку
  %TEMP%\Zentrix CSL-update и запускает его без окна. Эта папка уже в
  исключениях; если KES останавливает и установщик — добавьте ещё одно
  доверенное приложение маской пути:
    <папка Zentrix CSL-update из списка выше>\ZentrixCSL-Setup-*.exe
  Если KES уже нашёл программу: НЕ нажимайте «Лечить» — откройте
  «Хранилище» / «Карантин», восстановите ZentrixCSL.exe / NetMonitorAgent.exe
  и только потом запустите программу снова.
  Если KES управляется Kaspersky Security Center — доверенные приложения и
  исключения задаются в ПОЛИТИКЕ (Политика → Общие настройки → Исключения →
  «Доверенные приложения»): локальные настройки политика запрещает или
  перезаписывает.
"@
Write-Host ''
if ($kesDir -and -not $kesTrustedAuto) {
    Write-Host $trusted -ForegroundColor Yellow
}
$list = 'Исключения (папки):' + [Environment]::NewLine + (($dirs | ForEach-Object { Get-DirMask $_ }) -join [Environment]::NewLine) +
    [Environment]::NewLine + [Environment]::NewLine + 'Доверенные приложения:' + [Environment]::NewLine + ($procs -join [Environment]::NewLine)
if ($kesAuto) {
    if ($kesTrustedAuto) {
        Write-Host 'Kaspersky настроен автоматически: исключения папок и доверенные программы.' -ForegroundColor Green
        Write-Host 'Флажки доверенных программ скопированы с уже существующей записи списка — проверьте, что у ZentrixCSL.exe и NetMonitorAgent.exe отмечено «Не контролировать активность приложения».'
        return
    }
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
