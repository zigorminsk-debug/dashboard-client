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
# 1.0.292: проверка запуска avp.com из скрипта исключений — функции
# Join-AvpArg и Invoke-Avp берутся из installer/kes-exclusions.ps1 как есть.
# Только чтение (EXPORT). У владельца скрипт 1.0.291 «висел»: выгрузка без
# пароля ждала ввода логина в консоли. Теперь ввод закрыт: без пароля — быстрая
# ошибка, с паролем — выгрузка. Пароль в вывод не попадает.
$src = [IO.File]::ReadAllText((Join-Path $env:GITHUB_WORKSPACE 'installer\kes-exclusions.ps1'), [Text.Encoding]::UTF8)
$i1 = $src.IndexOf('function Join-AvpArg(')
$i2 = $src.IndexOf('function Get-KasCreds(')
if ($i1 -lt 0 -or $i2 -le $i1) { Write-Host "Функции Invoke-Avp в скрипте не найдены"; exit 0 }
$script:kasLog = New-Object System.Collections.Generic.List[string]
function Write-KasLog([string]$s) { [void]$script:kasLog.Add($s) }
Invoke-Expression $src.Substring($i1, $i2 - $i1)
Write-Host ("Join-AvpArg: " + (Join-AvpArg 'a b') + ' ' + (Join-AvpArg 'x"y') + ' ' + (Join-AvpArg 'c:\d e\') + ' ' + (Join-AvpArg '/k=v'))
$f = Join-Path $dir 'tz-invoke.xml'
foreach ($mode in 'без пароля', 'с паролем') {
    Remove-Item -LiteralPath $f -ErrorAction SilentlyContinue
    $a = @('EXPORT', 'TrustedZoneTask', $f)
    if ($mode -eq 'с паролем') { $a += $auth }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $r = Invoke-Avp $avp $a 60
    $sw.Stop()
    $n = -1
    if (Test-Path -LiteralPath $f) { try { $x = New-Object Xml.XmlDocument; $x.Load($f); $n = @($x.SelectSingleNode("//*[@name='localExclusionRules']").ChildNodes | Where-Object { $_.NodeType -eq 'Element' }).Count } catch { $n = -2 } }
    Write-Host ("Invoke-Avp " + $mode + ": код " + $r.Code + ", " + [int]$sw.Elapsed.TotalSeconds + " с, файл " + (Test-Path -LiteralPath $f) + ", записей " + $n + " ; " + (Hide (Last2 $r.Out)))
}
$pw = @($script:kasLog | Where-Object { $env:KES_PASSWORD -and $_.Contains($env:KES_PASSWORD) }).Count
Write-Host ("Журнал Invoke-Avp: строк " + $script:kasLog.Count + ", с паролем в открытом виде " + $pw)
exit 0
