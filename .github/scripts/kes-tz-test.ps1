# Проверка исключений KES 12+ (профиль TrustedZoneTask) на образцах (1.0.290).
# Запускается в CI (build.yml) штатным Windows PowerShell 5.1: kes-exclusions.ps1
# -TestXml правит синтетическую выгрузку, устройство которой повторяет реальную
# выгрузку KES 14.2 (имена и типы узлов сняты runner'ом, пути заменены):
# список с записями (новые — копии первой, маска без «\» исправляется) и пустой
# список (запись по образцу). Файл — UTF-8 с BOM (кириллица в PowerShell 5.1).
param([string]$Root = (Get-Location).Path)
$src = [IO.File]::ReadAllText((Join-Path $Root 'installer\kes-exclusions.ps1'), [Text.Encoding]::UTF8)
$ps = Join-Path $env:RUNNER_TEMP 'kes-tz.ps1'
[IO.File]::WriteAllText($ps, $src, (New-Object Text.UTF8Encoding $true))
$ErrorActionPreference = 'Continue'
trap { Write-Host ("::error title=TrustedZoneTask::строка " + $_.InvocationInfo.ScriptLineNumber + ": " + $_.Exception.Message); $script:fail = $true; continue }
$z = '00000000000000000000000000000000'
$rec = '<key name="0000"><key name="object"><tBINARY name="LockedFields">' + $z + '</tBINARY><tBINARY name="MandatoriedFields">' + $z + '</tBINARY><tSTRING name="mask">C:\Program Files\Zentrix CSL Agent</tSTRING><tBOOL name="recurse">0</tBOOL></key><key name="taskList"><tDWORD name="x">5</tDWORD></key><tBINARY name="LockedFields">' + $z + '</tBINARY><tBINARY name="MandatoriedFields">' + $z + '</tBINARY><tBOOL name="enable">1</tBOOL><tDWORD name="triggers">1</tDWORD><tSTRING name="description">мой</tSTRING><tSTRING name="verdictMask"></tSTRING><tSTRING name="verdictPath"></tSTRING><tDWORD name="scope">0</tDWORD><tDWORD name="hashType">2</tDWORD><tSTRING name="hashData">ABCDEF</tSTRING><tSTRING name="groupId"></tSTRING></key><key name="0001"><key name="object"><tBINARY name="LockedFields">' + $z + '</tBINARY><tBINARY name="MandatoriedFields">' + $z + '</tBINARY><tSTRING name="mask">D:\Data\</tSTRING><tBOOL name="recurse">1</tBOOL></key><key name="taskList"></key><tBOOL name="enable">1</tBOOL><tDWORD name="triggers">1</tDWORD><tSTRING name="description"></tSTRING></key>'
$head = '<propertiesmap><key name="Product"><key name="profiles"><key name="TrustedZoneTask"><key name="settings"><key name="exclusionRules"></key><key name="localExclusionRules">'
$tail = '</key><key name="localTrustedAppRules"></key><tBOOL name="allowUseLocalExclusionRules">1</tBOOL></key></key></key></key></propertiesmap>'
$a = Join-Path $env:RUNNER_TEMP 'tz-a.xml'
$b = Join-Path $env:RUNNER_TEMP 'tz-b.xml'
[IO.File]::WriteAllText($a, $head + $rec + $tail, (New-Object Text.UTF8Encoding $true))
[IO.File]::WriteAllText($b, $head + $tail, (New-Object Text.UTF8Encoding $true))
$script:fail = $false
foreach ($f in $a, $b) {
  $out = (& powershell -NoProfile -ExecutionPolicy Bypass -File $ps -TestXml $f 2>&1 | Out-String)
  $code = $LASTEXITCODE
  foreach ($l in ($out -split '\r?\n')) { if ($l.Trim()) { Write-Host ("::notice title=TestXml " + (Split-Path $f -Leaf) + "::" + $l) } }
  if ($code -ne 0) { Write-Host "::error title=TrustedZoneTask::код $code"; $fail = $true; continue }
  if ($out -match '(?i)exception|error|ошибка|не удается|cannot') { Write-Host "::error title=TrustedZoneTask::ошибки PowerShell в выводе скрипта"; $fail = $true }
  $x = New-Object Xml.XmlDocument
  $x.Load($f + '.out.xml')
  $list = $x.SelectSingleNode("//*[@name='localExclusionRules']")
  $items = @($list.ChildNodes | Where-Object { $_.NodeType -eq 'Element' })
  $masks = @($items | ForEach-Object { $_.SelectSingleNode("*[@name='object']/*[@name='mask']").InnerText })
  foreach ($w in 'C:\Program Files\Zentrix CSL Agent\', 'C:\Users\u\AppData\Local\Programs\NetMonitor\') {
    if ($masks -notcontains $w) { Write-Host "::error title=TrustedZoneTask::$f — нет маски $w"; $fail = $true }
  }
  $names = @($items | ForEach-Object { $_.GetAttribute('name') })
  $new = @($items | Where-Object { $_.SelectSingleNode("*[@name='description']").InnerText -eq 'Zentrix CSL' })
  foreach ($n in $new) {
    foreach ($k in "*[@name='object']/*[@name='LockedFields']", "*[@name='object']/*[@name='recurse']", "*[@name='enable']", "*[@name='triggers']", "*[@name='scope']", "*[@name='hashType']") {
      if (-not $n.SelectSingleNode($k)) { Write-Host "::error title=TrustedZoneTask::$f — в новой записи нет $k"; $fail = $true }
    }
    if ($n.SelectSingleNode("*[@name='object']/*[@name='recurse']").InnerText -ne '1' -or $n.SelectSingleNode("*[@name='hashType']").InnerText -ne '0') { Write-Host "::error title=TrustedZoneTask::$f — recurse/hashType"; $fail = $true }
    if (@($n.SelectSingleNode("*[@name='taskList']").ChildNodes | Where-Object { $_.NodeType -eq 'Element' }).Count -ne 0) { Write-Host "::error title=TrustedZoneTask::$f — taskList не очищен"; $fail = $true }
    if ($n.SelectSingleNode("*[@name='hashData']") -and $n.SelectSingleNode("*[@name='hashData']").InnerText) { Write-Host "::error title=TrustedZoneTask::$f — хеш образца скопирован"; $fail = $true }
  }
  if ($f -eq $a) {
    if (($names -join ',') -ne '0000,0001,0002') { Write-Host "::error title=TrustedZoneTask::номера записей: $($names -join ',')"; $fail = $true }
    if ($masks -notcontains 'D:\Data\') { Write-Host "::error title=TrustedZoneTask::пропала чужая запись"; $fail = $true }
    if ($items[0].SelectSingleNode("*[@name='description']").InnerText -ne 'мой') { Write-Host "::error title=TrustedZoneTask::тронуто описание чужой записи"; $fail = $true }
  } else {
    if (($names -join ',') -ne '0000,0001') { Write-Host "::error title=TrustedZoneTask::номера записей (пустой список): $($names -join ',')"; $fail = $true }
  }
  Write-Host ($f + ': ' + ($names -join ',') + ' ; ' + ($masks -join ' | '))
}
if ($fail) { exit 1 }
exit 0
