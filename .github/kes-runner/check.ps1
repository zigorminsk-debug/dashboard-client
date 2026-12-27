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
Write-Host ("::notice title=avp.com HELP EXPORT (код " + $LASTEXITCODE + ")::" + (($help -split '\r?\n' | Where-Object { $_.Trim() } | Select-Object -First 40) -join ' | '))
exit 0
