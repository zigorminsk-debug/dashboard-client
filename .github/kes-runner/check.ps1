# Проверка runner'а с KES — только чтение (см. .github/workflows/kes-runner.yml)
$ErrorActionPreference = 'Continue'
# повторная проверка: логин/пароль из секретов KES_LOGIN / KES_PASSWORD
trap { Write-Host ("::warning title=Ошибка PowerShell::" + $_.Exception.Message + " (строка " + $_.InvocationInfo.ScriptLineNumber + ")"); continue }
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Host ("::notice title=Учётная запись::" + $id.Name + "; администратор: " + $admin)
Write-Host ("::notice title=Windows / PowerShell::" + [Environment]::OSVersion.VersionString + "; PowerShell " + $PSVersionTable.PSVersion)
$svc = @(Get-CimInstance Win32_Service -Filter "Name like 'actions.runner.%'" -ErrorAction SilentlyContinue)
foreach ($s in $svc) { Write-Host ("::notice title=Служба runner'а::" + $s.Name + " — " + $s.State + ", от имени " + $s.StartName) }
$avp = $null
foreach ($r in "${env:ProgramFiles(x86)}\Kaspersky Lab", "$env:ProgramFiles\Kaspersky Lab") {
  if (-not $avp -and (Test-Path $r)) { $avp = (Get-ChildItem $r -Filter avp.com -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1).FullName }
}
if (-not $avp) { Write-Host "::warning title=Kaspersky::avp.com не найден"; exit 0 }
$ver = (Get-Item ($avp -replace 'avp\.com$', 'avp.exe')).VersionInfo
Write-Host ("::notice title=Kaspersky::" + $ver.ProductName + " " + $ver.ProductVersion + " — " + $avp)
foreach ($n in 'avp', 'klnagent') {
  $s = Get-Service -Name $n -ErrorAction SilentlyContinue
  if ($s) { Write-Host ("::notice title=Служба " + $n + "::" + $s.Status) }
}
$help = (& $avp HELP EXPORT 2>&1 | Out-String)
$hl = @($help -split '\r?\n' | Where-Object { $_.Trim() })
Write-Host ("::notice title=HELP EXPORT строк::" + $hl.Count)
for ($i = 0; $i -lt $hl.Count; $i += 25) {
    Write-Host ("HELP " + $i + ": " + (($hl[$i..([Math]::Min($i + 24, $hl.Count - 1))] | ForEach-Object { $_.Trim() }) -join ' | '))
}
# Пробные выгрузки в папку на этом компьютере. В вывод — только код,
# размер и первые байты (без значений). Пароль защиты — из секрета
# KES_PASSWORD (переменная окружения), в вывод не попадает.
$auth = @()
if ($env:KES_PASSWORD) {
    $login = 'KLAdmin'
    if ($env:KES_LOGIN) { $login = $env:KES_LOGIN }
    # каждый аргумент отдельно: в PowerShell запятая связывает сильнее «+»
    $auth = @(('/login=' + $login), ('/password=' + $env:KES_PASSWORD))
    Write-Host ("::notice title=Пароль KES::секрет KES_PASSWORD задан, логин " + $login)
} else {
    Write-Host "::warning title=Пароль KES::секрет KES_PASSWORD не задан или недоступен этому запуску — EXPORT без пароля"
}
# Ввод логина и пароля. KES 14.2 при включённой «Защите паролем» спрашивает
# «Enter login:» даже у HELP/EXPORT — пробуем передать их через stdin.
# Пароль — только из переменной окружения, из вывода вырезается.
function Hide([string]$o) { if ($env:KES_PASSWORD) { $o = $o.Replace($env:KES_PASSWORD, '***') }; return $o }
function Last3([string]$o) { return (($o -split '\r?\n' | Where-Object { $_.Trim() } | Select-Object -Last 3) -join ' | ') }
$stdin = ''
if ($env:KES_PASSWORD) { $stdin = $login + "`r`n" + $env:KES_PASSWORD + "`r`n" }
$dir = Join-Path $env:ProgramData 'ZentrixCSL-Kaspersky\runner-test'
New-Item -ItemType Directory -Path $dir -Force | Out-Null
if ($stdin) {
    $help2 = Hide ($stdin | & $avp HELP EXPORT 2>&1 | Out-String)
    $hl2 = @($help2 -split '\r?\n' | Where-Object { $_.Trim() })
    Write-Host ("EXPORT HELP через stdin: код " + $LASTEXITCODE + ", строк " + $hl2.Count + " ; " + (($hl2 | Select-Object -Last 2) -join ' | '))
    for ($i = 0; $i -lt $hl2.Count; $i += 20) {
        Write-Host ("HELP2 " + $i + ": " + (($hl2[$i..([Math]::Min($i + 19, $hl2.Count - 1))] | ForEach-Object { $_.Trim() }) -join ' | '))
    }
}
# Признаки пароля без значения: пробелы/кавычки по краям или внутри ломают разбор аргументов
if ($env:KES_PASSWORD) {
    $pw = $env:KES_PASSWORD
    Write-Host ("EXPORT пароль: пробелы по краям " + ($pw -ne $pw.Trim()) + ", перевод строки " + ($pw -match "[\r\n]") + ", пробел внутри " + ($pw.Trim() -match ' ') + ", кавычка " + ($pw -match '"') + ", не-ASCII " + ($pw -match '[^\x20-\x7E]'))
}
function Run-Raw([string]$argline) {
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = $avp
    $psi.Arguments = $argline
    $psi.UseShellExecute = $false
    $psi.WorkingDirectory = (Get-Location).Path
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $pr = [Diagnostics.Process]::Start($psi)
    $pr.StandardInput.Close()
    $out = $pr.StandardOutput.ReadToEnd() + $pr.StandardError.ReadToEnd()
    if (-not $pr.WaitForExit(90000)) { $pr.Kill(); $out += ' [timeout]' }
    return @($pr.ExitCode, (Hide $out))
}
function Show-Xml([string]$f) {
    try {
        $x = New-Object Xml.XmlDocument
        $x.Load($f)
        $all = @($x.SelectNodes('//*'))
        Write-Host ("XML элементов: " + $all.Count + ", корень: " + $x.DocumentElement.Name)
        $names = $all | Group-Object Name | Sort-Object Count -Descending | Select-Object -First 60 | ForEach-Object { $_.Name + "=" + $_.Count }
        Write-Host ("XML имена: " + ($names -join ', '))
        $attrs = @($x.SelectNodes('//@*')) | Group-Object Name | Sort-Object Count -Descending | Select-Object -First 30 | ForEach-Object { $_.Name + "=" + $_.Count }
        Write-Host ("XML атрибуты: " + ($attrs -join ', '))
        $hits = @{}
        foreach ($e in $all) {
            if ($e.Name -match '(?i)exclu|trust|skip|except') {
                $path = $e.Name
                $p = $e.ParentNode
                $d = 0
                while ($p -and $p.NodeType -eq 'Element' -and $d -lt 4) { $path = $p.Name + '/' + $path; $p = $p.ParentNode; $d++ }
                $hits[$path] = 1 + [int]$hits[$path]
            }
        }
        Write-Host ("XML пути: " + (($hits.Keys | Sort-Object | Select-Object -First 40 | ForEach-Object { $_ + " x" + $hits[$_] }) -join '; '))
    } catch { Write-Host ("XML не разобран: " + $_.Exception.Message) }
}
if ($env:KES_PASSWORD) {
    $pw = $env:KES_PASSWORD
    # только да/нет — значение не выводится
    Write-Host ("EXPORT пароль-форма: начинается с / " + $pw.StartsWith('/') + ", есть = " + $pw.Contains('=') + ", есть < " + $pw.Contains('<') + ", встречается в справке " + $help.Contains($pw))
    $tests = @(
        @('P1-programdata-без-кавычек', (Join-Path $dir 'fm1.xml'), $true),
        @('P2-runner-temp', (Join-Path $env:RUNNER_TEMP 'fm2.xml'), $true),
        @('P3-без-пароля', (Join-Path $dir 'fm3.xml'), $false),
        @('P4-dat', (Join-Path $dir 'fm4.dat'), $true),
        @('P5-txt', (Join-Path $dir 'fm5.txt'), $true)
    )
    foreach ($t in $tests) {
        $f = $t[1]
        Remove-Item -LiteralPath $f -ErrorAction SilentlyContinue
        $line = 'EXPORT File_Monitoring ' + $f
        if ($t[2]) { $line += ' /login=' + $login + ' /password=' + $pw }
        $r = Run-Raw $line
        $len = -1
        $head = ''
        if (Test-Path -LiteralPath $f) {
            $len = (Get-Item -LiteralPath $f).Length
            $b = [IO.File]::ReadAllBytes($f)
            $n = [Math]::Min(12, $b.Length)
            if ($n -gt 0) { $head = (($b[0..($n - 1)] | ForEach-Object { $_.ToString('X2') }) -join ' ') }
        }
        Write-Host ("EXPORT " + $t[0] + ": код " + $r[0] + ", размер " + $len + ", байты " + $head + " ; " + (Last3 $r[1]))
        if ($len -gt 0 -and $f.EndsWith('.xml')) { Show-Xml $f }
    }
    Remove-Item -LiteralPath (Join-Path $env:RUNNER_TEMP 'fm2.xml') -ErrorAction SilentlyContinue
    # Как вызывает агент (1.0.283): через PowerShell «& $avp ... @auth»
    $fA = Join-Path $dir 'fmA.xml'
    Remove-Item -LiteralPath $fA -ErrorAction SilentlyContinue
    $oA = Hide (& $avp EXPORT File_Monitoring $fA @auth 2>&1 | Out-String)
    Write-Host ("EXPORT PS-вызов: код " + $LASTEXITCODE + ", файл " + (Test-Path -LiteralPath $fA) + " ; " + (Last3 $oA))
    $oA2 = Hide ($null | & $avp EXPORT File_Monitoring $fA @auth 2>&1 | Out-String)
    Write-Host ("EXPORT PS-вызов-stdin-null: код " + $LASTEXITCODE + ", файл " + (Test-Path -LiteralPath $fA) + " ; " + (Last3 $oA2))
    # Устройство списков исключений — только имена элементов и число записей
    $fx = Join-Path $dir 'fm1.xml'
    if (Test-Path -LiteralPath $fx) {
        $x = New-Object Xml.XmlDocument
        $x.Load($fx)
        foreach ($nm in 'ExcludeList', 'ExcludeByMask', 'ExcludeByVerdictMaskList', 'UseTrustedProcessManager', 'UseExcludes') {
            $n = $x.SelectSingleNode("//*[local-name()='File_Monitoring']/*[local-name()='settings']/*[local-name()='" + $nm + "']")
            if ($null -eq $n) { Write-Host ("EXPORT XML " + $nm + ": нет"); continue }
            $sub = @($n.SelectNodes('.//*'))
            $kids = @($n.ChildNodes | Where-Object { $_.NodeType -eq 'Element' })
            $an = (@($n.Attributes) | ForEach-Object { $_.Name }) -join ','
            $tree = ($sub | Group-Object Name | ForEach-Object { $_.Name + '=' + $_.Count }) -join ','
            $txt = 'пусто'
            if ($n.InnerText) { $txt = 'есть текст' }
            Write-Host ("EXPORT XML " + $nm + ": атрибуты [" + $an + "], детей " + $kids.Count + ", " + $txt + ", поддерево " + $tree)
        }
        # Общие исключения KES 12+ — ищем профили со словом Exclu/Trust в имени (кроме File_Monitoring)
        Write-Host ("EXPORT XML корень-ns: '" + $x.DocumentElement.NamespaceURI + "'; профили: " + ((@($x.SelectNodes("//*[local-name()='profiles']/*")) | ForEach-Object { $_.Name }) -join ','))
    }
    # Контроль: заведомо неверный пароль и несуществующий логин — отличается ли ответ
    foreach ($c in @(@('W1-неверный-пароль', $login, 'Wrong-Zx9-NotThePassword'), @('W2-нет-такого-логина', 'NoSuchUserZx9', $pw))) {
        $r = Run-Raw ('EXPORT File_Monitoring ' + (Join-Path $dir 'w.xml') + ' /login=' + $c[1] + ' /password=' + $c[2])
        Write-Host ("EXPORT " + $c[0] + ": код " + $r[0] + " ; " + (Last3 $r[1]))
    }
    # Только имя файла (документация KES 12: файл кладётся в C:\Windows\SysWOW64).
    # Найденный файл переносится в $dir, из системных папок удаляется.
    foreach ($ext in 'xml', 'dat') {
        $name = 'zentrix-fm-test.' + $ext
        $places = @((Join-Path $dir $name), (Join-Path $env:windir ('SysWOW64\' + $name)), (Join-Path $env:windir ('System32\' + $name)), (Join-Path (Split-Path $avp) $name))
        foreach ($pl in $places) { Remove-Item -LiteralPath $pl -ErrorAction SilentlyContinue }
        $old = Get-Location
        Set-Location $dir
        $r = Run-Raw ('EXPORT File_Monitoring ' + $name + ' /login=' + $login + ' /password=' + $pw)
        Set-Location $old
        $found = @($places | Where-Object { Test-Path -LiteralPath $_ })
        $where = ($found | ForEach-Object { $_ + ' (' + (Get-Item -LiteralPath $_).Length + ' байт)' }) -join ', '
        Write-Host ("EXPORT P6-имя-" + $ext + ": код " + $r[0] + ", где: " + $where + " ; " + (Last3 $r[1]))
        $local = Join-Path $dir ('P6.' + $ext)
        Remove-Item -LiteralPath $local -ErrorAction SilentlyContinue
        foreach ($fp in $found) {
            if (-not (Test-Path -LiteralPath $local)) { Copy-Item -LiteralPath $fp -Destination $local }
            if ($fp -ne (Join-Path $dir $name)) { Remove-Item -LiteralPath $fp -Force -ErrorAction SilentlyContinue }
        }
        if (Test-Path -LiteralPath $local) {
            $b = [IO.File]::ReadAllBytes($local)
            $n = [Math]::Min(12, $b.Length)
            Write-Host ("EXPORT P6-" + $ext + " байты: " + (($b[0..($n - 1)] | ForEach-Object { $_.ToString('X2') }) -join ' '))
            if ($ext -eq 'xml') { Show-Xml $local }
        }
    }
}
# Справка IMPORT (без выполнения)
$hi = @((Hide ($stdin | & $avp HELP IMPORT 2>&1 | Out-String)) -split '\r?\n' | Where-Object { $_.Trim() })
Write-Host ("HELP IMPORT: " + (($hi | Select-Object -First 25 | ForEach-Object { $_.Trim() }) -join ' | '))
exit 0
