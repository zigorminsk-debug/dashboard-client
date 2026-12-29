# Проверка runner'а с KES — ТОЛЬКО ЧТЕНИЕ (см. .github/workflows/kes-runner.yml)
# Логин/пароль — из секретов KES_LOGIN / KES_PASSWORD; значения в вывод не попадают.
# Вывод компактный: GitHub показывает не больше 50 аннотаций на задание.
#
# Поиск, где KES 14.2 хранит исключения: в окне «Защита от файловых угроз →
# Исключения» видно «Всего исключений: 2», а ExcludeList профилей
# File_Monitoring / Scan_My_Computer / AMSI пуст. Выгружаются ВСЕ профили из
# HELP EXPORT (и выгрузка без профиля), в каждом ищутся непустые списки с
# exclu/trust/scope в имени и узлы, где значение похоже на путь или маску.
# В вывод — только служебные имена узлов (буквы, цифры, _), их типы и число
# записей. Сами пути, маски и прочие значения НЕ выводятся.
$ErrorActionPreference = 'Continue'
trap { Write-Host ("Ошибка PowerShell: " + $_.Exception.Message + " (строка " + $_.InvocationInfo.ScriptLineNumber + ")"); continue }
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$avp = $null
foreach ($r in "${env:ProgramFiles(x86)}\Kaspersky Lab", "$env:ProgramFiles\Kaspersky Lab") {
  if (-not $avp -and (Test-Path $r)) { $avp = (Get-ChildItem $r -Filter avp.com -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1).FullName }
}
if (-not $avp) { Write-Host "Kaspersky: avp.com не найден"; exit 0 }
$ver = (Get-Item ($avp -replace 'avp\.com$', 'avp.exe')).VersionInfo
Write-Host ("Система: " + $id.Name + ", администратор " + $admin + "; " + $ver.ProductName + " " + $ver.ProductVersion)
function Hide([string]$o) { if ($env:KES_PASSWORD) { $o = $o.Replace($env:KES_PASSWORD, '***') }; return $o }
function Last2([string]$o) { return (($o -split '\r?\n' | Where-Object { $_.Trim() } | Select-Object -Last 2) -join ' | ') }
if (-not $env:KES_PASSWORD) { Write-Host "Пароль KES: секрет KES_PASSWORD недоступен"; exit 0 }
$login = 'KLAdmin'
if ($env:KES_LOGIN) { $login = $env:KES_LOGIN }
$auth = @(('/login=' + $login), ('/password=' + $env:KES_PASSWORD))
$dir = Join-Path $env:ProgramData 'ZentrixCSL-Kaspersky\runner-test\all'
New-Item -ItemType Directory -Path $dir -Force | Out-Null

# Безопасное имя узла: только служебные идентификаторы, остальное — «<?>»
function Safe-Name([string]$n) { if ($n -match '^[A-Za-z_][A-Za-z0-9_]{0,48}$') { return $n }; return '<?>' }
function Node-Path($e) {
    $parts = @()
    $p = $e
    while ($p -and $p.NodeType -eq 'Element' -and $p.GetAttribute('name')) { $parts = @(Safe-Name $p.GetAttribute('name')) + $parts; $p = $p.ParentNode }
    # Product/profiles/<Профиль>/settings — общее начало, сокращаем
    $s = $parts -join '/'
    return ($s -replace '^Product/profiles/[^/]+/settings/', '~/' -replace '^Product/', '')
}
# Значение похоже на путь, маску или имя файла (сами значения не печатаются)
$pathRe = '(?i)^([a-z]:\\|\\\\|%[a-z_]+%|\*\\|\*\.|[^\\/:*?"<>|\s]+\.(exe|dll|sys|com|bat|cmd|ps1|log|tmp|db|mdf|ldf|vhdx?|vmdk)$)'

# Выгрузка всех 34 профилей выполнена в прошлом запуске: ExcludeList везде
# пуст (и в реестре ...\File_Monitoring\settings\ExcludeList — 0 записей).
# Значит, «Всего исключений: 2» хранятся в общем списке, не в профиле.
# Общий список исключений KES 14.2: EXPORT TrustedZoneTask →
# settings/localExclusionRules (хранилище EKA, не реестр и не ExcludeList
# профилей). С согласия владельца:
#  1) в лог — только числовые поля записей (triggers, scope, hashType) и формат
#     имени записи; пути и маски НЕ выводятся;
#  2) пробный IMPORT: копия первой записи с тестовой папкой → проверка, что
#     записей стало на одну больше и тестовая на месте → IMPORT исходной
#     выгрузки → проверка, что всё как было. Сравнение масок — без вывода.
$testDir = Join-Path $env:ProgramData 'ZentrixCSL-Kaspersky\runner-test\zx-test\'
New-Item -ItemType Directory -Path $testDir -Force | Out-Null
function Tz-Export([string]$f) {
    Remove-Item -LiteralPath $f -ErrorAction SilentlyContinue
    $o = Hide (& $avp EXPORT TrustedZoneTask $f @auth 2>&1 | Out-String)
    $c = $LASTEXITCODE
    if (-not (Test-Path -LiteralPath $f)) { Write-Host ("EXPORT: код " + $c + ", файла нет ; " + (Last2 $o)); return $null }
    $x = New-Object Xml.XmlDocument
    $x.PreserveWhitespace = $true
    $x.Load($f)
    return $x
}
function Tz-Rules($x) {
    $r = $x.SelectSingleNode("//*[@name='TrustedZoneTask']/*[@name='settings']/*[@name='localExclusionRules']")
    if (-not $r) { return $null }
    return $r
}
function Tz-Items($rules) { return @($rules.ChildNodes | Where-Object { $_.NodeType -eq 'Element' }) }
function Tz-Field($rec, [string]$n) { $e = $rec.SelectSingleNode("*[@name='" + $n + "']"); if ($e) { return $e.InnerText }; return $null }
function Tz-Mask($rec) { $e = $rec.SelectSingleNode("*[@name='object']/*[@name='mask']"); if ($e) { return $e.InnerText }; return '' }
function Tz-Masks($x) { $r = Tz-Rules $x; if (-not $r) { return @() }; return @(Tz-Items $r | ForEach-Object { (Tz-Mask $_).ToLowerInvariant() }) }
function Name-Shape([string]$n) { if ($n -match '^\d{1,6}$') { return $n }; if ($n -match '^\{?[0-9a-fA-F-]{32,38}\}?$') { return 'GUID' }; return ('другое, длина ' + $n.Length) }

$orig = Join-Path $dir 'tz-orig.xml'
$x0 = Tz-Export $orig
if (-not $x0) { exit 0 }
Copy-Item -LiteralPath $orig -Destination (Join-Path $dir ('tz-orig-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.xml')) -Force
$r0 = Tz-Rules $x0
$items = @(Tz-Items $r0)
$n0 = $items.Count
$masks0 = Tz-Masks $x0
$k = 0
foreach ($rec in $items) {
    $k++
    Write-Host ("запись " + $k + ": имя " + (Name-Shape $rec.GetAttribute('name')) + ", triggers=" + (Tz-Field $rec 'triggers') + ", scope=" + (Tz-Field $rec 'scope') + ", hashType=" + (Tz-Field $rec 'hashType') + ", enable=" + (Tz-Field $rec 'enable') + ", recurse=" + $rec.SelectSingleNode("*[@name='object']/*[@name='recurse']").InnerText)
}
if ($n0 -lt 1) { Write-Host "Записей нет — пробный IMPORT пропущен"; exit 0 }
if ($masks0 -contains $testDir.ToLowerInvariant()) { Write-Host "Тестовая запись уже есть (прошлый запуск не вернул настройки) — IMPORT пропущен"; exit 0 }
$names = @($items | ForEach-Object { $_.GetAttribute('name') })
$numeric = @($names | Where-Object { $_ -match '^\d{1,6}$' }).Count -eq $names.Count
if (-not $numeric) { Write-Host "Имена записей не числовые — IMPORT пропущен до разбора"; exit 0 }
$w = $names[0].Length
$next = ([int](($names | ForEach-Object { [int]$_ } | Measure-Object -Maximum).Maximum) + 1).ToString().PadLeft($w, '0')

# 2a. Добавить тестовую запись — копию первой
$x1 = Tz-Export (Join-Path $dir 'tz-base.xml')
$r1 = Tz-Rules $x1
$src = @(Tz-Items $r1)[0]
$new = $src.CloneNode($true)
$new.SetAttribute('name', $next)
$new.SelectSingleNode("*[@name='object']/*[@name='mask']").InnerText = $testDir
$new.SelectSingleNode("*[@name='object']/*[@name='recurse']").InnerText = '1'
$d = $new.SelectSingleNode("*[@name='description']"); if ($d) { $d.InnerText = 'Zentrix CSL runner test' }
[void]$r1.AppendChild($new)
$testXml = Join-Path $dir 'tz-test.xml'
$x1.Save($testXml)
$o = Hide (& $avp IMPORT $testXml @auth 2>&1 | Out-String)
Write-Host ("IMPORT с тестовой записью: код " + $LASTEXITCODE + " ; " + (Last2 $o))
$x2 = Tz-Export (Join-Path $dir 'tz-after.xml')
if ($x2) {
    $m2 = Tz-Masks $x2
    Write-Host ("После: записей " + $m2.Count + " (было " + $n0 + "), тестовая на месте " + ($m2 -contains $testDir.ToLowerInvariant()) + ", прежние на месте " + (@($masks0 | Where-Object { $m2 -notcontains $_ }).Count -eq 0))
    $t = @(Tz-Items (Tz-Rules $x2) | Where-Object { (Tz-Mask $_).ToLowerInvariant() -eq $testDir.ToLowerInvariant() })
    if ($t.Count) { Write-Host ("Тестовая после IMPORT: имя " + (Name-Shape $t[0].GetAttribute('name')) + ", triggers=" + (Tz-Field $t[0] 'triggers') + ", scope=" + (Tz-Field $t[0] 'scope') + ", enable=" + (Tz-Field $t[0] 'enable') + ", описание сохранено " + ((Tz-Field $t[0] 'description') -eq 'Zentrix CSL runner test')) }
}

# 2b. Вернуть исходные настройки
$same = $false
for ($try = 1; $try -le 2; $try++) {
    $o = Hide (& $avp IMPORT $orig @auth 2>&1 | Out-String)
    Write-Host ("IMPORT исходной выгрузки (попытка " + $try + "): код " + $LASTEXITCODE + " ; " + (Last2 $o))
    $x3 = Tz-Export (Join-Path $dir 'tz-restored.xml')
    if (-not $x3) { continue }
    $m3 = Tz-Masks $x3
    $same = ($m3.Count -eq $n0) -and (@($masks0 | Where-Object { $m3 -notcontains $_ }).Count -eq 0) -and -not ($m3 -contains $testDir.ToLowerInvariant())
    Write-Host ("Возврат: записей " + $m3.Count + " (исходно " + $n0 + "), тестовой нет " + (-not ($m3 -contains $testDir.ToLowerInvariant())) + ", исходные совпали " + $same)
    if ($same) { break }
}
if (-not $same) { Write-Host "ВНИМАНИЕ: исходный список не восстановлен — удалите тестовое исключение zx-test вручную в KES" }
exit 0
