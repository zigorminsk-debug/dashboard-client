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

# 1. Список профилей
$help = (& $avp HELP EXPORT 2>&1 | Out-String)
$profiles = @()
foreach ($line in ($help -split '\r?\n')) {
    $t = $line.Trim()
    if ($t -match '^([A-Za-z][A-Za-z0-9_]{2,40})(\s|$)') {
        $w = $Matches[1]
        if ($w -notmatch '^(HELP|EXPORT|IMPORT|Usage|avp|Examples?|Profile|Profiles|Task|Tasks|Available|The|Options?|Parameters?|Kaspersky|Copyright|Note|Syntax|filename)$') { $profiles += $w }
    }
}
$profiles = @($profiles | Select-Object -Unique)
Write-Host ("Профили HELP EXPORT (" + $profiles.Count + "): " + ($profiles -join ', '))

# 2. Выгрузка каждого профиля + без профиля
$sizes = @()
$hits = @()
$targets = @($profiles) + @('(без профиля)')
foreach ($prof in $targets) {
    $nm = $prof
    if ($prof -eq '(без профиля)') { $nm = '_none' }
    $f = Join-Path $dir ($nm + '.xml')
    Remove-Item -LiteralPath $f -ErrorAction SilentlyContinue
    if ($nm -eq '_none') { $o = Hide (& $avp EXPORT $f @auth 2>&1 | Out-String) } else { $o = Hide (& $avp EXPORT $prof $f @auth 2>&1 | Out-String) }
    $code = $LASTEXITCODE
    if (-not (Test-Path -LiteralPath $f)) { $sizes += ($prof + '=нет(' + $code + ')'); continue }
    $sizes += ($prof + '=' + (Get-Item -LiteralPath $f).Length)
    try {
        $x = New-Object Xml.XmlDocument
        $x.Load($f)
        # а) непустые списки exclu/trust/scope: путь, тип и число дочерних записей
        foreach ($e in @($x.SelectNodes('//*[@name]'))) {
            $n = $e.GetAttribute('name')
            if ($n -notmatch '(?i)exclu|trust|scope|skip|allow') { continue }
            $kids = @($e.ChildNodes | Where-Object { $_.NodeType -eq 'Element' })
            if ($kids.Count -eq 0) { continue }
            # структура первой записи: тип:имя дочерних узлов (без значений)
            $first = $kids[0]
            $sub = (@($first.SelectNodes('.//*')) | ForEach-Object { $_.LocalName + ':' + (Safe-Name $_.GetAttribute('name')) } | Select-Object -First 25) -join ','
            $hits += ($prof + ': ' + (Node-Path $e) + ' <' + $e.LocalName + '> записей ' + $kids.Count + ' [' + $first.LocalName + ':' + (Safe-Name $first.GetAttribute('name')) + ' → ' + $sub + ']')
        }
        # б) узлы со значением, похожим на путь или маску: где лежат (имена), сколько
        $pp = @{}
        foreach ($e in @($x.SelectNodes('//*[@name]'))) {
            $k = @($e.ChildNodes | Where-Object { $_.NodeType -eq 'Element' })
            if ($k.Count -gt 0) { continue }
            if ($e.InnerText -and $e.InnerText.Trim() -match $pathRe) {
                $key = (Node-Path $e.ParentNode) + '/' + $e.LocalName + ':' + (Safe-Name $e.GetAttribute('name'))
                if ($pp.ContainsKey($key)) { $pp[$key]++ } else { $pp[$key] = 1 }
            }
        }
        if ($pp.Count) { $hits += ($prof + ' пути: ' + (($pp.Keys | Sort-Object | Select-Object -First 12 | ForEach-Object { $_ + '×' + $pp[$_] }) -join ' ; ')) }
    } catch { $hits += ($prof + ': XML не разобран (' + $code + '): ' + $_.Exception.Message) }
}
Write-Host ("Размеры: " + ($sizes -join ', '))
if ($hits.Count -eq 0) { Write-Host "Ни в одном профиле непустых списков исключений и путей нет" }
$hits | Select-Object -First 30 | ForEach-Object { Write-Host $_ }
if ($hits.Count -gt 30) { Write-Host ("… ещё " + ($hits.Count - 30)) }

# 3. Реестр KES: только имена разделов с exclu/trust (значения не читаются)
$rk = @()
foreach ($root in 'HKLM:\SOFTWARE\WOW6432Node\KasperskyLab', 'HKLM:\SOFTWARE\KasperskyLab') {
    if (-not (Test-Path $root)) { continue }
    try {
        foreach ($k in @(Get-ChildItem -Path $root -Recurse -ErrorAction SilentlyContinue | Select-Object -First 20000)) {
            $leaf = Split-Path $k.Name -Leaf
            if ($leaf -match '(?i)exclu|trust') { $rk += (($k.Name -replace '^HKEY_LOCAL_MACHINE\\SOFTWARE\\', '') + ' (' + $k.SubKeyCount + '/' + $k.ValueCount + ')') }
        }
    } catch { $rk += ($root + ': ' + $_.Exception.Message) }
}
$rk = @($rk | ForEach-Object { if ($_ -match '^[A-Za-z0-9_\\ ./()-]{1,200}$') { $_ } else { '<?>' } } | Select-Object -Unique)
Write-Host ("Реестр (exclu/trust, разделов " + $rk.Count + "): " + (($rk | Select-Object -First 8) -join ' ; '))
exit 0
