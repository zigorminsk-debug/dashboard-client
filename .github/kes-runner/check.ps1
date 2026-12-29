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
# Реестр показал раздел profiles\TrustedZoneTask («Доверенная зона», общий
# список исключений; в HELP EXPORT его нет). Его устройство: дерево разделов,
# ИМЕНА параметров и их тип. Данные параметров не читаются.
$tz = $null
foreach ($root in 'HKLM:\SOFTWARE\WOW6432Node\KasperskyLab\protected\KES.14.2\profiles\TrustedZoneTask', 'HKLM:\SOFTWARE\KasperskyLab\protected\KES.14.2\profiles\TrustedZoneTask') {
    if (-not $tz -and (Test-Path $root)) { $tz = Get-Item $root }
}
$lines = New-Object System.Collections.ArrayList
function Walk($k, [string]$rel, [int]$depth) {
    $subs = @($k.GetSubKeyNames())
    $vn = @($k.GetValueNames() | ForEach-Object { (Safe-Name $_) + ':' + $k.GetValueKind($_) })
    $label = $rel
    if (-not $label) { $label = 'TrustedZoneTask' }
    [void]$lines.Add($label + ' [разделов ' + $subs.Count + '] ' + ($vn -join ','))
    if ($depth -ge 7) { return }
    $i = 0
    foreach ($s in $subs) {
        $i++
        # в списках (0000, 0001 …) подробно — только первые две записи
        if ($s -match '^\d+$' -and $i -gt 2) { continue }
        $c = $k.OpenSubKey($s)
        if ($c) { Walk $c ($rel + '\' + (Safe-Name2 $s)) ($depth + 1) }
    }
}
function Safe-Name2([string]$n) { if ($n -match '^[A-Za-z0-9_]{1,48}$') { return $n }; return '<?>' }
if ($tz) { Walk $tz '' 0 } else { [void]$lines.Add('TrustedZoneTask: раздела нет') }
Write-Host ("TrustedZoneTask: строк " + $lines.Count)
$lines | Select-Object -First 26 | ForEach-Object { Write-Host ($_ -replace '^\\', '') }
if ($lines.Count -gt 26) { Write-Host ("… ещё " + ($lines.Count - 26)) }

# Пробная выгрузка TrustedZoneTask (EXPORT — только чтение): код, размер и
# структура XML по именам узлов; значения не выводятся.
$f = Join-Path $dir 'TrustedZoneTask.xml'
Remove-Item -LiteralPath $f -ErrorAction SilentlyContinue
$o = Hide (& $avp EXPORT TrustedZoneTask $f @auth 2>&1 | Out-String)
$code = $LASTEXITCODE
if (-not (Test-Path -LiteralPath $f)) { Write-Host ("EXPORT TrustedZoneTask: код " + $code + ", файла нет ; " + (Last2 $o)) } else {
    $x = New-Object Xml.XmlDocument
    $x.Load($f)
    $kn = @()
    foreach ($e in @($x.SelectNodes('//*[@name]'))) {
        $kids = @($e.ChildNodes | Where-Object { $_.NodeType -eq 'Element' })
        if ($kids.Count -gt 0) { $kn += ((Node-Path $e) + '(' + $kids.Count + ')') }
    }
    Write-Host ("EXPORT TrustedZoneTask: код " + $code + ", " + (Get-Item -LiteralPath $f).Length + " байт; узлы: " + (($kn | Select-Object -First 40) -join ' ; '))
}
exit 0
