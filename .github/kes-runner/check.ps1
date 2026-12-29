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
# Пункт А (с согласия владельца): пробная загрузка БЕЗ ИЗМЕНЕНИЙ — выгрузить
# File_Monitoring и загрузить тот же файл обратно (XML, затем .dat); после
# каждой загрузки — новая выгрузка и сравнение с исходной. В вывод — коды,
# размеры и «совпало / не совпало», без значений настроек.
function H([string]$f) { if (Test-Path -LiteralPath $f) { return (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash }; return '' }
function Exp([string]$f) {
    Remove-Item -LiteralPath $f -ErrorAction SilentlyContinue
    $o = Hide (& $avp EXPORT File_Monitoring $f @auth 2>&1 | Out-String)
    $len = -1
    if (Test-Path -LiteralPath $f) { $len = (Get-Item -LiteralPath $f).Length }
    return @($LASTEXITCODE, $len, (Last2 $o))
}
$bx = Join-Path $dir 'before.xml'
$bd = Join-Path $dir 'before.dat'
$r1 = Exp $bx
$r2 = Exp $bd
Write-Host ("A: исходная выгрузка xml код " + $r1[0] + " (" + $r1[1] + " байт), dat код " + $r2[0] + " (" + $r2[1] + " байт)")
if ($r1[1] -gt 0) {
    $o = Hide (& $avp IMPORT $bx @auth 2>&1 | Out-String)
    $ic = $LASTEXITCODE
    $ax = Join-Path $dir 'after-xml.xml'
    $r3 = Exp $ax
    Write-Host ("A: IMPORT xml код " + $ic + " ; " + (Last2 $o) + " ; повторная выгрузка код " + $r3[0] + ", совпадает с исходной: " + ((H $ax) -eq (H $bx)))
}
if ($r2[1] -gt 0) {
    $o = Hide (& $avp IMPORT $bd @auth 2>&1 | Out-String)
    $ic = $LASTEXITCODE
    $ax2 = Join-Path $dir 'after-dat.xml'
    $r4 = Exp $ax2
    Write-Host ("A: IMPORT dat код " + $ic + " ; " + (Last2 $o) + " ; повторная выгрузка код " + $r4[0] + ", совпадает с исходной: " + ((H $ax2) -eq (H $bx)))
}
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
