package agent

// Software inventory (1.0.48): every swEvery (and on the command «sw-scan»)
// the OS part (software_windows.go) lists the installed programs (Programs
// and Features: the machine and the loaded user profiles), the activation of
// Windows and Office and the names of the running programs (portable
// AnyDesk / RustDesk are not installed). The list goes to Zentrix CSL only
// when Zentrix CSL does not have it yet (Reply.SoftwareSum); the activation
// and the running programs go with every report. The last result is kept in
// software.json.

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

const (
	swEvery    = 6 * time.Hour
	swFirst    = 4 * time.Minute
	swMaxItems = 1500
	swMaxProcs = 400
)

// swScanFn: the OS hook (replaced in tests).
var swScanFn = swScanOS

// swMon is the monitor of the running agent (nil before Run) — for the
// command.
var swMon *swMonitor

type swMonitor struct {
	mu      sync.Mutex
	path    string
	inv     *report.SoftwareInv
	srvSum  string // the list Zentrix CSL has (Reply.SoftwareSum)
	scanReq chan struct{}
	Wake    chan struct{}
	now     func() time.Time
}

func newSWMonitor(dir string) *swMonitor { return newSWMonitorAt(dir, time.Now) }

func newSWMonitorAt(dir string, now func() time.Time) *swMonitor {
	m := &swMonitor{path: filepath.Join(dir, "software.json"), scanReq: make(chan struct{}, 1), Wake: make(chan struct{}, 1), now: now}
	if b, err := os.ReadFile(m.path); err == nil {
		var inv report.SoftwareInv
		if json.Unmarshal(b, &inv) == nil && !inv.CheckedAt.IsZero() {
			m.inv = &inv
		}
	}
	return m
}

// Loop scans every swEvery.
func (m *swMonitor) Loop(stop <-chan struct{}) {
	next := m.now().Add(swFirst)
	m.mu.Lock()
	if m.inv != nil {
		if n := m.inv.CheckedAt.Add(swEvery); n.After(next) {
			next = n
		}
	}
	m.mu.Unlock()
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		case <-m.scanReq:
			next = m.now()
		}
		if !m.now().Before(next) {
			m.scan()
			next = m.now().Add(swEvery)
		}
	}
}

func (m *swMonitor) scan() {
	out, err := swScanFn()
	inv := parseSWScan(out, m.now())
	if inv.Error == "" && err != nil && len(inv.Items) == 0 {
		inv.Error = err.Error()
	}
	m.mu.Lock()
	if inv.Error != "" && len(inv.Items) == 0 && m.inv != nil {
		keep := *m.inv // keep the last good list, show the error
		keep.Error = inv.Error
		inv = &keep
	}
	m.inv = inv
	b, _ := json.Marshal(inv)
	if werr := os.WriteFile(m.path, b, 0o600); werr != nil {
		log.Printf("Программы: не удалось сохранить %s: %v", m.path, werr)
	}
	m.mu.Unlock()
	if inv.Error != "" {
		log.Printf("Программы: опись не удалась: %s", inv.Error)
	}
	select {
	case m.Wake <- struct{}{}:
	default:
	}
}

// requestScan: the command «sw-scan».
func (m *swMonitor) requestScan() string {
	select {
	case m.scanReq <- struct{}{}:
	default:
	}
	return "Опись программ запущена — результат придёт со следующими отчётами (до минуты)"
}

// hasName — есть ли в описи программа с подстрокой: сверка после установки из
// папки WPI («✓ найдено в описи»), тот же список, что и по кнопке «Программы».
func (m *swMonitor) hasName(substr string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	substr = strings.ToLower(strings.TrimSpace(substr))
	if m.inv == nil || substr == "" {
		return false
	}
	for _, it := range m.inv.Items {
		if strings.Contains(strings.ToLower(it.Name), substr) {
			return true
		}
	}
	return false
}

// attach puts the inventory into the report: the list only when Zentrix CSL
// does not have it.
func (m *swMonitor) attach(rep *report.Report) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.inv == nil {
		return
	}
	c := *m.inv
	c.Activation = append([]report.Activation{}, m.inv.Activation...)
	if c.Sum == m.srvSum {
		c.Items, c.Full = nil, false
	} else {
		c.Items, c.Full = append([]report.SWItem{}, m.inv.Items...), true
	}
	rep.Software = &c
}

// ack: Reply.SoftwareSum of a delivered report.
func (m *swMonitor) ack(sum string) {
	m.mu.Lock()
	m.srvSum = sum
	m.mu.Unlock()
}

// parseSWScan reads the output of the script (TAG\tk=v… lines).
func parseSWScan(out string, now time.Time) *report.SoftwareInv {
	inv := &report.SoftwareInv{CheckedAt: now.UTC(), Items: []report.SWItem{}, Activation: []report.Activation{}, Running: []string{}}
	seen := map[string]bool{}
	procs := map[string]bool{}
	end := false
	var actErr string
	for _, line := range strings.Split(out, "\n") {
		tag, kv := splitPSLine(line)
		switch tag {
		case "SW":
			name := trimRunesAgent(kv["name"], 200)
			if name == "" || len(inv.Items) >= swMaxItems {
				continue
			}
			it := report.SWItem{Name: name, Version: trimRunesAgent(kv["ver"], 60), Publisher: trimRunesAgent(kv["pub"], 120), User: trimRunesAgent(kv["user"], 100)}
			if d := strings.TrimSpace(kv["date"]); len(d) == 8 && allDigits(d) {
				it.Installed = d
			}
			k := strings.ToLower(it.Name + "\x00" + it.Version + "\x00" + it.User)
			if seen[k] {
				continue
			}
			seen[k] = true
			inv.Items = append(inv.Items, it)
		case "ACT":
			kind := kv["kind"]
			if kind != "windows" && kind != "office" || len(inv.Activation) >= 20 {
				continue
			}
			st, err := strconv.Atoi(kv["st"])
			if err != nil {
				continue
			}
			g, _ := strconv.Atoi(kv["grace"])
			inv.Activation = append(inv.Activation, report.Activation{Kind: kind, Name: trimRunesAgent(kv["name"], 160), Channel: trimRunesAgent(kv["ch"], 40), Status: st, GraceMin: g, Key: trimRunesAgent(kv["key"], 5)})
		case "ACTERR":
			actErr = kv["msg"]
		case "PROC":
			for _, p := range strings.Split(kv["n"], ",") {
				p = strings.ToLower(strings.TrimSpace(p))
				if p != "" && len(p) <= 80 && len(procs) < swMaxProcs {
					procs[p] = true
				}
			}
		case "ERR":
			inv.Error = trimRunesAgent(kv["msg"], 300)
		case "END":
			end = true
		}
	}
	sort.Slice(inv.Items, func(i, j int) bool {
		a, b := strings.ToLower(inv.Items[i].Name), strings.ToLower(inv.Items[j].Name)
		if a != b {
			return a < b
		}
		return inv.Items[i].User < inv.Items[j].User
	})
	for p := range procs {
		inv.Running = append(inv.Running, p)
	}
	sort.Strings(inv.Running)
	if !end && inv.Error == "" {
		inv.Error = "опись программ не завершилась"
	}
	if len(inv.Activation) == 0 && actErr != "" && inv.Error == "" {
		inv.ActError = trimRunesAgent(actErr, 200)
	}
	inv.Count = len(inv.Items)
	inv.Sum = report.SoftwareSum(inv.Items)
	return inv
}

func allDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}

func trimRunesAgent(s string, n int) string {
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// swUninstall: команда «sw-uninstall» (1.0.175) — удаление установленной
// программы по точному имени из описи. Панель присылает DisplayName уже
// сверенный со списком этого компьютера; здесь последняя проверка, дальше ОС
// (software_windows.go): запись Uninstall в реестре и её удаление.
func swUninstall(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", fmt.Errorf("пустое название программы")
	}
	if len([]rune(name)) > 200 { // опись режет по 200 знаков, не байтам
		return "", fmt.Errorf("название длиннее 200 знаков")
	}
	if strings.ContainsAny(name, "\r\n\x00") {
		return "", fmt.Errorf("недопустимые символы в названии")
	}
	return swUninstallOS(name)
}

// swUninstallScript: скрипт деинсталляции. Имя уходит в одиночную строку
// PowerShell (psQuote удваивает кавычки, проверка выше запрещает переводы
// строк) — в командную строку оно не попадает; что выполняется, решает только
// реестр (QuietUninstallString / UninstallString / msiexec). Совместим с
// PowerShell 2.0, как и опись (psSWScan).
func swUninstallScript(name string) string {
	return `$ErrorActionPreference='SilentlyContinue'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
$name = ` + psQuote(name) + `
$roots = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')
$entry = $null
$entryKey = ''
foreach ($r in $roots) {
  if (-not (Test-Path -LiteralPath $r)) { continue }
  foreach ($k in @(Get-ChildItem -LiteralPath $r -ErrorAction SilentlyContinue)) {
    $v = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
    if ($v -and $v.DisplayName -and $v.DisplayName -eq $name) { $entry = $v; $entryKey = $k.PSChildName; break }
  }
  if ($entry) { break }
}
if (-not $entry) {
  Write-Output ('Не найдено в списке машины: ' + $name + '. Если программа установлена только для одного пользователя — удалите её вручную на компьютере.')
  exit 1
}
$ver = [string]$entry.DisplayVersion
$us = [string]$entry.UninstallString
$cmd = ''
$how = ''
if ($entry.QuietUninstallString) {
  $cmd = [string]$entry.QuietUninstallString
  $how = 'тихое удаление'
} elseif ($us -match '(?i)msiexec' -and $entryKey -match '^\{[0-9A-Fa-f-]{36}\}$') {
  $cmd = 'msiexec /x ' + $entryKey + ' /qn /norestart'
  $how = 'тихое удаление MSI'
} elseif ($us -match '(?i)msiexec(\.exe)?\s+/[iIxX]\s*(\{[0-9A-Fa-f-]{36}\})') {
  $cmd = 'msiexec /x ' + $Matches[2] + ' /qn /norestart'
  $how = 'тихое удаление MSI'
} elseif ($us) {
  $cmd = $us
  $how = 'установщик запущен не в тихом режиме'
} else {
  Write-Output ('У записи «' + $name + '» нет строки удаления (UninstallString) — снимите программу вручную.')
  exit 1
}
$env:NM_UNINST = $cmd
$err = ''
$p = $null
try { $p = Start-Process -FilePath 'cmd.exe' -ArgumentList '/c','%NM_UNINST%' -Wait -PassThru -ErrorAction Stop } catch { $err = $_.Exception.Message }
if (-not $p) {
  Write-Output ('Не удалось запустить установщик: ' + $err)
  exit 1
}
$code = $p.ExitCode
$left = $false
foreach ($r in $roots) {
  if (-not (Test-Path -LiteralPath $r)) { continue }
  foreach ($k in @(Get-ChildItem -LiteralPath $r -ErrorAction SilentlyContinue)) {
    $v = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
    if ($v -and $v.DisplayName -and $v.DisplayName -eq $name) { $left = $true }
  }
}
if ($left) {
  Write-Output ('Установщик отработал (код ' + $code + '), но запись осталась: ' + $name + ' ' + $ver + ' — возможно, нужна перезагрузка или установщик не подтвердил удаление.')
  exit 1
}
$msg = 'Удалено: ' + $name + ' ' + $ver + ' (код установщика ' + $code + ', ' + $how + ')'
if ($code -eq 3010) { $msg += '; установщик просит перезагрузить компьютер' }
Write-Output $msg
`
}
