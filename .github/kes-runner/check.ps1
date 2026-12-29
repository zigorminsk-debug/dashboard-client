# Проверка runner'а с KES — только чтение (см. .github/workflows/kes-runner.yml)
# Логин/пароль — из секретов KES_LOGIN / KES_PASSWORD; значения в вывод не попадают.
# Вывод компактный: GitHub показывает не больше 50 аннотаций на задание.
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
# каждый аргумент отдельно: в PowerShell запятая связывает сильнее «+»
$auth = @(('/login=' + $login), ('/password=' + $env:KES_PASSWORD))
Write-Host ("Пароль KES: задан, логин " + $login)
$dir = Join-Path $env:ProgramData 'ZentrixCSL-Kaspersky\runner-test'
New-Item -ItemType Directory -Path $dir -Force | Out-Null
# Пункт А выполнен в прошлом запуске (обе обратные загрузки прошли; итог не
# напечатался — «H» в PowerShell = псевдоним Get-History). IMPORT больше НЕ
# выполняется: сравниваем оставшиеся файлы — какие настройки (имена) добавились,
# пропали или изменились и сколько значений поменялось. Значения не выводятся.
function Get-Sha([string]$f) { if (Test-Path -LiteralPath $f) { return (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash }; return '' }
function Get-Map([string]$f) {
    $m = @{}
    $x = New-Object Xml.XmlDocument
    $x.Load($f)
    foreach ($e in @($x.SelectNodes('//*[@name]'))) {
        $path = $e.GetAttribute('name')
        $p = $e.ParentNode
        while ($p -and $p.NodeType -eq 'Element' -and $p.GetAttribute('name')) { $path = $p.GetAttribute('name') + '/' + $path; $p = $p.ParentNode }
        $kids = @($e.ChildNodes | Where-Object { $_.NodeType -eq 'Element' })
        $v = ''
        if ($kids.Count -eq 0) { $v = $e.LocalName + ':' + $e.InnerText }
        $m[$path] = $v
    }
    return $m
}
function Diff-Maps([string]$label, [string]$a, [string]$b) {
    if (-not (Test-Path -LiteralPath $a) -or -not (Test-Path -LiteralPath $b)) { Write-Host ($label + ": файла нет"); return }
    $ma = Get-Map $a
    $mb = Get-Map $b
    $add = @($mb.Keys | Where-Object { -not $ma.ContainsKey($_) } | Sort-Object)
    $del = @($ma.Keys | Where-Object { -not $mb.ContainsKey($_) } | Sort-Object)
    $chg = @($ma.Keys | Where-Object { $mb.ContainsKey($_) -and $ma[$_] -ne $mb[$_] } | Sort-Object)
    $safe = { param($k) if ($k -match '^[A-Za-z0-9_/]{1,200}$') { $k } else { '<?>' } }
    Write-Host ($label + ": " + (Get-Item -LiteralPath $a).Length + " → " + (Get-Item -LiteralPath $b).Length + " байт; добавлено " + $add.Count + ", пропало " + $del.Count + ", изменено значений " + $chg.Count)
    if ($add.Count) { Write-Host ($label + " добавлено: " + (($add | Select-Object -First 30 | ForEach-Object { & $safe $_ }) -join ', ')) }
    if ($del.Count) { Write-Host ($label + " пропало: " + (($del | Select-Object -First 30 | ForEach-Object { & $safe $_ }) -join ', ')) }
    if ($chg.Count) { Write-Host ($label + " изменено: " + (($chg | Select-Object -First 30 | ForEach-Object { & $safe $_ }) -join ', ')) }
}
$bx = Join-Path $dir 'before.xml'
$now = Join-Path $dir 'now.xml'
Remove-Item -LiteralPath $now -ErrorAction SilentlyContinue
$null = (& $avp EXPORT File_Monitoring $now @auth 2>&1 | Out-String)
Diff-Maps 'A после IMPORT xml' $bx (Join-Path $dir 'after-xml.xml')
Diff-Maps 'A после IMPORT dat' (Join-Path $dir 'after-xml.xml') (Join-Path $dir 'after-dat.xml')
Diff-Maps 'A сейчас против исходной' $bx $now
# Контроль: неверный пароль
$o = Hide (& $avp EXPORT File_Monitoring (Join-Path $dir 'w.xml') ('/login=' + $login) '/password=Wrong-Zx9-NotIt' 2>&1 | Out-String)
Write-Host ("Неверный пароль: код " + $LASTEXITCODE + " ; " + (Last2 $o))
# Профили, где могут быть исключения / доверенные программы — только имена
# элементов и число записей, без значений (пути, маски, программы не выводятся)
foreach ($prof in 'File_Monitoring') {
    $f = Join-Path $dir ($prof + '.xml')
    Remove-Item -LiteralPath $f -ErrorAction SilentlyContinue
    $o = Hide (& $avp EXPORT $prof $f @auth 2>&1 | Out-String)
    $code = $LASTEXITCODE
    if (-not (Test-Path -LiteralPath $f)) { Write-Host ($prof + ": код " + $code + ", файла нет ; " + (Last2 $o)); continue }
    $len = (Get-Item -LiteralPath $f).Length
    $parts = @()
    try {
        $x = New-Object Xml.XmlDocument
        $x.Load($f)
        # имя настройки — в атрибуте name (тег у всех одинаковый). В вывод — только
        # служебные имена полей (буквы/цифры/_), всё прочее (пути, маски) — «<?>»
        $tags = (@($x.SelectNodes('//*')) | Group-Object LocalName | ForEach-Object { $_.Name + '=' + $_.Count }) -join ','
        foreach ($e in @($x.SelectNodes('//*[@name]'))) {
            $nm = $e.GetAttribute('name')
            if ($nm -notmatch '(?i)exclu|trust') { continue }
            $kids = @($e.ChildNodes | Where-Object { $_.NodeType -eq 'Element' })
            $sub = (@($e.SelectNodes('.//*')) | ForEach-Object { $k = $_.GetAttribute('name'); if ($k -match '^[A-Za-z_][A-Za-z0-9_]{0,40}$') { $_.LocalName + ':' + $k } else { $_.LocalName + ':<?>' } } | Group-Object | ForEach-Object { $_.Name + '=' + $_.Count }) -join ','
            $kind = 'пусто'
            if ($kids.Count -gt 0) { $kind = 'вложенных ' + $kids.Count + ' [' + $sub + ']' } elseif ($e.InnerText) { $kind = 'значение' }
            $an = (@($e.Attributes) | ForEach-Object { $_.Name }) -join ','
            $parts += ($nm + ' <' + $e.LocalName + ' ' + $an + '>: ' + $kind)
        }
        $parts = @('теги ' + $tags) + $parts
        Write-Host ($prof + ": код " + $code + ", " + $len + " байт, корень " + $x.DocumentElement.LocalName + " ns '" + $x.DocumentElement.NamespaceURI + "' ; " + ($parts -join ' ; '))
    } catch { Write-Host ($prof + ": код " + $code + ", " + $len + " байт, XML не разобран: " + $_.Exception.Message) }
}
# Двоичная выгрузка (только она принимается IMPORT в 14.2)
$fd = Join-Path $dir 'File_Monitoring.dat'
Remove-Item -LiteralPath $fd -ErrorAction SilentlyContinue
$o = Hide (& $avp EXPORT File_Monitoring $fd @auth 2>&1 | Out-String)
$dl = -1
if (Test-Path -LiteralPath $fd) { $dl = (Get-Item -LiteralPath $fd).Length }
Write-Host ("File_Monitoring.dat: код " + $LASTEXITCODE + ", " + $dl + " байт")
$hi = @((& $avp HELP IMPORT 2>&1 | Out-String) -split '\r?\n' | Where-Object { $_.Trim() } | Select-Object -Skip 2 -First 6 | ForEach-Object { $_.Trim() })
Write-Host ("HELP IMPORT: " + ($hi -join ' | '))
exit 0
