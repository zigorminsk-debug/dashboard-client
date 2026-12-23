# kes-exclusions.ps1 — исключения антивируса для Zentrix CSL (1.0.251)
#
# Зачем: Kaspersky Endpoint Security (KES) и другие антивирусы иногда
# удаляют или блокируют файлы панели и агента (вмешательство в процессы,
# съём экрана, службы) — владелец просил «чтобы не удалял программу и не
# блочил её». Скрипт:
#   1) добавляет исключения в Microsoft Defender автоматически;
#   2) для Kaspersky (avp.exe) выводит точный список для «Исключений»
#      и «Доверенных приложений» и кладёт его в буфер обмена — автоматизировать
#      исключения KES из командной строки нельзя, они управляются из
#      интерфейса или политикой Kaspersky Security Center.
#
# Запуск: PowerShell ОТ АДМИНИСТРАТОРА на машине с панелью и/или агентом
#   powershell -ExecutionPolicy Bypass -File .\kes-exclusions.ps1
# Только показать список, ничего не меняя:  -PrintOnly

param([switch]$PrintOnly)

$ErrorActionPreference = 'Continue'

# Папки и процессы программы: панель ({autopf}\Zentrix CSL, данные
# %APPDATA%\NetMonitor) и агент ({autopf}\Zentrix CSL Agent, данные
# C:\ProgramData\NetMonitorAgent). Имена файлов — как их кладёт установщик.
$dirs = @(
    "$env:ProgramFiles\Zentrix CSL",
    "${env:ProgramFiles(x86)}\Zentrix CSL",
    "$env:ProgramFiles\Zentrix CSL Agent",
    "${env:ProgramFiles(x86)}\Zentrix CSL Agent",
    "$env:APPDATA\NetMonitor",
    "$env:ProgramData\NetMonitorAgent"
) | Where-Object { $_ -and (Test-Path $_) }

$procs = @()
foreach ($d in $dirs) {
    foreach ($n in 'ZentrixCSL.exe', 'NetMonitorAgent.exe', 'NetMonitor.exe') {
        $p = Join-Path $d $n
        if (Test-Path $p) { $procs += $p }
    }
}

# Портативный запуск и автообновление держат exe рядом с данными — добавляем
# и такие копии, если найдены.
foreach ($base in "$env:APPDATA\NetMonitor", "$env:ProgramData\NetMonitorAgent") {
    if (Test-Path $base) {
        Get-ChildItem $base -Filter '*.exe' -ErrorAction SilentlyContinue |
            ForEach-Object { $procs += $_.FullName }
    }
}

Write-Host '=== Zentrix CSL: исключения для антивируса ===' -ForegroundColor Cyan
Write-Host ''
Write-Host 'Найденные папки:'
$dirs | ForEach-Object { Write-Host "  $_" }
Write-Host ''
Write-Host 'Процессы (для доверенных приложений):'
$procs | ForEach-Object { Write-Host "  $_" }

if ($dirs.Count -eq 0) {
    Write-Host ''
    Write-Host 'Папки программы не найдены — скрипт запускать на машине с панелью или агентом.' -ForegroundColor Yellow
    return
}

if ($PrintOnly) { return }

# --- Microsoft Defender: автоматически ---
$defenderOK = $false
try {
    $null = Get-MpComputerStatus -ErrorAction Stop
    $defenderOK = $true
} catch {
    Write-Host ''
    Write-Host 'Microsoft Defender не найден (активен другой антивирус) — пропуск.' -ForegroundColor DarkGray
}
if ($defenderOK) {
    Write-Host ''
    Write-Host 'Добавляю исключения в Microsoft Defender…' -ForegroundColor Cyan
    foreach ($d in $dirs) {
        Add-MpPreference -ExclusionPath $d -ErrorAction SilentlyContinue
    }
    foreach ($p in $procs) {
        Add-MpPreference -ExclusionProcess $p -ErrorAction SilentlyContinue
    }
    Write-Host 'Готово: пути и процессы добавлены в исключения Defender.' -ForegroundColor Green
}

# --- Kaspersky Endpoint Security: список для ручного ввода ---
$avp = Get-ChildItem "$env:ProgramFiles\Kaspersky Lab*", "${env:ProgramFiles(x86)}\Kaspersky Lab*" -Filter 'avp.exe' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
if ($avp) {
    Write-Host ''
    Write-Host "Обнаружен Kaspersky Endpoint Security: $($avp.FullName)" -ForegroundColor Cyan
    Write-Host @"

Исключения KES добавляются в интерфейсе (или политикой KSC):
  1. KES → шестерёнка (Параметры) → «Параметры угроз и исключений» →
     «Управление параметрами» → «Исключения» → «Добавить».
     Добавьте КАЖДУЮ папку из списка выше.
  2. Там же → «Доверенные приложения» → «Добавить» → укажите приложение
     по пути из списка процессов выше, отметьте:
       - «Не проверять открытые файлы»
       - «Не блокировать работу приложения»
       - «Не наследовать ограничения родительского процесса»
  3. Проверьте «Карантин»: если файлы ZentrixCSL.exe / NetMonitorAgent.exe
     уже попали туда — «Восстановить», затем повторите исключения.
  4. Если KES управляется Kaspersky Security Center — исключения задаются
     политикой (Политика → Общие настройки → Исключения), локальные
     исключения политика может перезаписать.

Список путей скопирован в буфер обмена.
"@ -ForegroundColor White
    $list = 'Исключения (папки):' + [Environment]::NewLine + ($dirs -join [Environment]::NewLine) +
        [Environment]::NewLine + [Environment]::NewLine + 'Доверенные приложения:' + [Environment]::NewLine + ($procs -join [Environment]::NewLine)
    try { Set-Clipboard -Value $list } catch { Write-Host '(буфер обмена недоступен — перепишите список вручную)' }
} elseif (-not $defenderOK) {
    Write-Host ''
    Write-Host 'Ни Defender, ни Kaspersky не обнаружены — добавьте исключения из списка выше в свой антивирус вручную.' -ForegroundColor Yellow
}
