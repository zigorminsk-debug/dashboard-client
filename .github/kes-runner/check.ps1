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
# 3. Реестр KES: непустые разделы, в имени которых есть признаки списка
# исключений. Печатаются только имена разделов и ИМЕНА параметров первой
# записи с типом; данные параметров НЕ читаются и не выводятся.
$re = '(?i)exclu|trust|scope|zone|skip|ignore|white|allow|except'
$rk = @()
$cnt = 0
foreach ($root in 'HKLM:\SOFTWARE\WOW6432Node\KasperskyLab', 'HKLM:\SOFTWARE\KasperskyLab') {
    if (-not (Test-Path $root)) { continue }
    foreach ($k in @(Get-ChildItem -Path $root -Recurse -ErrorAction SilentlyContinue | Select-Object -First 60000)) {
        $cnt++
        $leaf = Split-Path $k.Name -Leaf
        if ($leaf -notmatch $re) { continue }
        if ($k.SubKeyCount -eq 0 -and $k.ValueCount -eq 0) { continue }
        $nm = ($k.Name -replace '^HKEY_LOCAL_MACHINE\\SOFTWARE\\(WOW6432Node\\)?KasperskyLab\\protected\\', '' -replace '^HKEY_LOCAL_MACHINE\\SOFTWARE\\', '')
        if ($nm -notmatch '^[A-Za-z0-9_\\ .()-]{1,220}$') { $nm = '<?>' }
        $info = $nm + ' (разделов ' + $k.SubKeyCount + ', параметров ' + $k.ValueCount + ')'
        try {
            $src = $k
            $subs = @($k.GetSubKeyNames())
            if ($subs.Count -gt 0) { $src = $k.OpenSubKey($subs[0]) }
            $vn = @($src.GetValueNames() | Select-Object -First 15 | ForEach-Object { (Safe-Name $_) + ':' + $src.GetValueKind($_) })
            $sn = @($src.GetSubKeyNames() | Select-Object -First 8 | ForEach-Object { Safe-Name $_ })
            $info += ' ; первая запись: ' + ($vn -join ',') + ' / ' + ($sn -join ',')
        } catch { $info += ' ; ' + $_.Exception.GetType().Name }
        $rk += $info
    }
}
Write-Host ("Реестр KES: просмотрено разделов " + $cnt + ", непустых с признаками списка " + $rk.Count)
$rk | Select-Object -First 30 | ForEach-Object { Write-Host $_ }
if ($rk.Count -gt 30) { Write-Host ("… ещё " + ($rk.Count - 30)) }
exit 0
