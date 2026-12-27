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
# размер, первая строка-заголовок (без значений) и имена узлов XML.
$dir = Join-Path $env:ProgramData 'ZentrixCSL-Kaspersky\runner-test'
New-Item -ItemType Directory -Path $dir -Force | Out-Null
foreach ($t in @(@('product', 'xml'), @('product', 'txt'), @('File_Monitoring', 'xml'), @('File_Monitoring', 'txt'))) {
    $f = Join-Path $dir ($t[0] + '.' + $t[1])
    Remove-Item -LiteralPath $f -ErrorAction SilentlyContinue
    $o = (& $avp EXPORT $t[0] $f 2>&1 | Out-String)
    $code = $LASTEXITCODE
    $len = -1
    $head = ''
    if (Test-Path -LiteralPath $f) {
        $len = (Get-Item -LiteralPath $f).Length
        $b = [IO.File]::ReadAllBytes($f)
        $n = [Math]::Min(16, $b.Length)
        $head = (($b[0..($n - 1)] | ForEach-Object { $_.ToString('X2') }) -join ' ')
    }
    $msg = ($o -split '\r?\n' | Where-Object { $_.Trim() } | Select-Object -Last 3) -join ' | '
    Write-Host ("EXPORT " + $t[0] + " ." + $t[1] + ": код " + $code + ", размер " + $len + ", байты " + $head + " ; " + $msg)
}
exit 0
