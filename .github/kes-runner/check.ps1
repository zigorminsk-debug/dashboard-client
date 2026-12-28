# Проверка runner'а с KES — только чтение (см. .github/workflows/kes-runner.yml)
$ErrorActionPreference = 'Continue'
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
    $auth = @('/login=' + $login, '/password=' + $env:KES_PASSWORD)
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
# Разбирает ли KES /login: только логин — должен спросить уже пароль, а не логин
$fD = Join-Path $dir 'File_Monitoring-D.xml'
$oD = Hide (& $avp EXPORT File_Monitoring $fD ('/login=' + $login) 2>&1 | Out-String)
Write-Host ("EXPORT D-login-only: код " + $LASTEXITCODE + " ; " + (Last3 $oD))
# Без PowerShell-обработки аргументов: Process с готовой строкой, stdin закрыт
function Run-Raw([string]$argline) {
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = $avp
    $psi.Arguments = $argline
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $pr = [Diagnostics.Process]::Start($psi)
    $pr.StandardInput.Close()
    $out = $pr.StandardOutput.ReadToEnd() + $pr.StandardError.ReadToEnd()
    if (-not $pr.WaitForExit(90000)) { $pr.Kill(); $out += ' [timeout]' }
    return @($pr.ExitCode, (Hide $out))
}
if ($env:KES_PASSWORD) {
    foreach ($q in @('', '"')) {
        $fG = Join-Path $dir ('File_Monitoring-G' + $q.Length + '.xml')
        Remove-Item -LiteralPath $fG -ErrorAction SilentlyContinue
        $r = Run-Raw ('EXPORT File_Monitoring "' + $fG + '" /login=' + $login + ' /password=' + $q + $env:KES_PASSWORD + $q)
        $lenG = -1
        if (Test-Path -LiteralPath $fG) { $lenG = (Get-Item -LiteralPath $fG).Length }
        Write-Host ("EXPORT G-raw кавычки=" + $q.Length + ": код " + $r[0] + ", размер " + $lenG + " ; " + (Last3 $r[1]))
    }
    $fE = Join-Path $dir 'File_Monitoring-E.xml'
    $r = Run-Raw ('EXPORT /login=' + $login + ' /password=' + $env:KES_PASSWORD + ' File_Monitoring "' + $fE + '"')
    Write-Host ("EXPORT E-auth-first: код " + $r[0] + ", файл " + (Test-Path -LiteralPath $fE) + " ; " + (Last3 $r[1]))
}
$variants = @(
    @('A-args', $true, $false)
)
foreach ($v in $variants) {
    $t = @('File_Monitoring', 'xml')
    $f = Join-Path $dir ($t[0] + '-' + $v[0] + '.xml')
    Remove-Item -LiteralPath $f -ErrorAction SilentlyContinue
    $a = @('EXPORT', $t[0], $f)
    if ($v[1]) { $a += $auth }
    if ($v[2] -and $stdin) { $o = ($stdin | & $avp @a 2>&1 | Out-String) } else { $o = (& $avp @a 2>&1 | Out-String) }
    $code = $LASTEXITCODE
    $o = Hide $o
    $len = -1
    $head = ''
    if (Test-Path -LiteralPath $f) {
        $len = (Get-Item -LiteralPath $f).Length
        $b = [IO.File]::ReadAllBytes($f)
        $n = [Math]::Min(16, $b.Length)
        if ($n -gt 0) { $head = (($b[0..($n - 1)] | ForEach-Object { $_.ToString('X2') }) -join ' ') }
    }
    Write-Host ("EXPORT " + $v[0] + " .xml: код " + $code + ", размер " + $len + ", байты " + $head + " ; " + (Last3 $o))
    # Структура XML — только ИМЕНА элементов и атрибутов (схема KES), без значений:
    # где лежат исключения и доверенные программы.
    if ($len -gt 0) {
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
            Write-Host ("XML пути исключений: " + $hits.Count)
            Write-Host ("XML пути: " + (($hits.Keys | Sort-Object | Select-Object -First 40 | ForEach-Object { $_ + " x" + $hits[$_] }) -join '; '))
        } catch { Write-Host ("XML не разобран: " + $_.Exception.Message) }
    }
    if ($len -gt 0) { break }
}
# Справка IMPORT (без выполнения)
$hi = @((Hide ($stdin | & $avp HELP IMPORT 2>&1 | Out-String)) -split '\r?\n' | Where-Object { $_.Trim() })
Write-Host ("HELP IMPORT: " + (($hi | Select-Object -First 25 | ForEach-Object { $_.Trim() }) -join ' | '))
exit 0
