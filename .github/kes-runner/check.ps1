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
# Общий список исключений найден: EXPORT TrustedZoneTask →
# settings/localExclusionRules (2 записи — те самые «Всего исключений: 2»).
# Настройки хранятся в хранилище EKA (useEkaStorage), а не в реестре — потому
# в реестре списка не было. Теперь устройство: ИМЕНА и ТИПЫ полей, без значений.
$f = Join-Path $dir 'TrustedZoneTask.xml'
Remove-Item -LiteralPath $f -ErrorAction SilentlyContinue
$o = Hide (& $avp EXPORT TrustedZoneTask $f @auth 2>&1 | Out-String)
Write-Host ("EXPORT TrustedZoneTask: код " + $LASTEXITCODE)
if (-not (Test-Path -LiteralPath $f)) { Write-Host (Last2 $o); exit 0 }
$x = New-Object Xml.XmlDocument
$x.Load($f)
$st = $x.SelectSingleNode("//*[@name='TrustedZoneTask']/*[@name='settings']")
function Desc($e) {
    $kids = @($e.ChildNodes | Where-Object { $_.NodeType -eq 'Element' })
    $an = (@($e.Attributes) | Where-Object { $_.Name -ne 'name' } | ForEach-Object { $_.Name }) -join '|'
    $t = $e.LocalName + ':' + (Safe-Name $e.GetAttribute('name'))
    if ($an) { $t += '{' + $an + '}' }
    if ($kids.Count) { $t += '(' + $kids.Count + ')' } elseif ($e.InnerText) { $t += '=…' + $e.InnerText.Length } else { $t += '=пусто' }
    return $t
}
if ($st) {
    Write-Host ("settings: " + ((@($st.ChildNodes | Where-Object { $_.NodeType -eq 'Element' }) | ForEach-Object { Desc $_ }) -join ', '))
    $rules = $st.SelectSingleNode("*[@name='localExclusionRules']")
    $n = 0
    foreach ($r in @($rules.ChildNodes | Where-Object { $_.NodeType -eq 'Element' })) {
        $n++
        Write-Host ("запись " + $n + " " + (Desc $r) + ": " + ((@($r.ChildNodes | Where-Object { $_.NodeType -eq 'Element' }) | ForEach-Object { Desc $_ }) -join ', '))
        foreach ($c in @($r.ChildNodes | Where-Object { $_.NodeType -eq 'Element' -and $_.ChildNodes.Count -gt 0 -and @($_.ChildNodes | Where-Object { $_.NodeType -eq 'Element' }).Count -gt 0 })) {
            Write-Host ("  " + (Safe-Name $c.GetAttribute('name')) + ": " + ((@($c.SelectNodes('.//*')) | ForEach-Object { Desc $_ }) -join ', '))
        }
    }
    # все прочие списки в settings (доверенные программы и т.п.) — тоже только имена
    foreach ($c in @($st.ChildNodes | Where-Object { $_.NodeType -eq 'Element' -and $_.GetAttribute('name') -ne 'localExclusionRules' -and @($_.ChildNodes | Where-Object { $_.NodeType -eq 'Element' }).Count -gt 0 })) {
        Write-Host ((Safe-Name $c.GetAttribute('name')) + ": " + ((@($c.SelectNodes('.//*')) | Select-Object -First 30 | ForEach-Object { Desc $_ }) -join ', '))
    }
}
# сам тег записи и корень — чтобы собрать новую запись по образцу
Write-Host ("корень " + $x.DocumentElement.LocalName + " {" + ((@($x.DocumentElement.Attributes) | ForEach-Object { $_.Name }) -join ',') + "}, XML " + $x.FirstChild.OuterXml.Length + " знаков объявления")
exit 0
