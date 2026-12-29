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

# Пробный IMPORT выполнен в прошлом запуске (3 записи → возврат к 2, исходные
# совпали). IMPORT больше НЕ выполняется. Теперь — скелет одной записи для
# шаблона: числа и флаги как есть, маска → MASK, текст → TEXT/пусто, двоичные
# поля → ZERO (все нули) или BIN<длина>. Сами пути не выводятся.
$x0 = Tz-Export (Join-Path $dir 'tz-now.xml')
if (-not $x0) { exit 0 }
$r0 = Tz-Rules $x0
$items = @(Tz-Items $r0)
Write-Host ("Записей сейчас: " + $items.Count + "; тестовой нет " + (-not ((Tz-Masks $x0) -contains $testDir.ToLowerInvariant())))
if ($items.Count) {
    $sk = $items[0].CloneNode($true)
    foreach ($e in @($sk.SelectNodes('.//*') )) {
        $kids = @($e.ChildNodes | Where-Object { $_.NodeType -eq 'Element' })
        if ($kids.Count) { continue }
        $t = $e.InnerText
        switch ($e.LocalName) {
            'tSTRING' { if ($e.GetAttribute('name') -eq 'mask') { $e.InnerText = 'MASK' } elseif ($t) { $e.InnerText = 'TEXT' } }
            'tBINARY' { if ($t -match '^0*$') { $e.InnerText = 'ZERO' + $t.Length } else { $e.InnerText = 'BIN' + $t.Length } }
            default { if ($t -notmatch '^-?\d{1,10}$') { $e.InnerText = 'V' + $t.Length } }
        }
    }
    $xml = $sk.OuterXml -replace '\s+', ' '
    for ($p = 0; $p -lt $xml.Length -and $p -lt 1800; $p += 450) { Write-Host ("скелет " + ($p / 450 + 1) + ": " + $xml.Substring($p, [Math]::Min(450, $xml.Length - $p))) }
    $set = $r0.ParentNode
    $lf = $set.SelectSingleNode("*[@name='LockedFields']")
    $ok = $set.SelectSingleNode("*[@name='allowUseLocalExclusionRules']")
    Write-Host ("settings: LockedFields нули " + ($lf.InnerText -match '^0*$') + ", allowUseLocalExclusionRules=" + $ok.InnerText + ", localExclusionRules " + $r0.OuterXml.Substring(0, $r0.OuterXml.IndexOf('>') + 1))
    Write-Host ("Начало файла: " + ($x0.FirstChild.NodeType) + " ; " + ($x0.DocumentElement.OuterXml.Substring(0, 60) -replace '\s+', ' '))
}
exit 0
