package agent

// Windows Update (1.0.48):
//   - every wuEvery (and on the command «wu-scan») the OS part
//     (winupdate_windows.go) asks Microsoft.Update.Session which updates are
//     missing and when an update was installed last;
//   - the command «wu-install» from Zentrix CSL schedules the installation:
//     at the given time the updates are downloaded and installed, and when
//     they need a restart (and the administrator allowed it) the logged-on
//     users are warned and the computer restarts after N minutes.
// The job is kept in winupdate.json, so it survives the restart of the agent
// and of the computer; the state goes to Zentrix CSL with every report.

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
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

const (
	wuEvery    = 6 * time.Hour
	wuFirst    = 3 * time.Minute
	wuTick     = 30 * time.Second
	wuMissed   = 6 * time.Hour // a job not started this long after its time (the computer was off) is dropped
	wuMaxItems = 40
)

// OS hooks (replaced in tests).
var (
	wuScanFn    = wuScanOS
	wuInstallFn = wuInstallHook()
	wuRebootFn  = wuRebootHook()
	wuAbortFn   = wuAbortHook()
	wuUptimeFn  = winapi.Uptime
)

// wuMon is the monitor of the running agent (nil before Run) — for the
// commands.
var wuMon *wuMonitor

type wuState struct {
	Last *report.WinUpdate `json:"last,omitempty"`
	Job  *report.WUJob     `json:"job,omitempty"`
}

type wuMonitor struct {
	mu       sync.Mutex
	path     string
	last     *report.WinUpdate
	job      *report.WUJob
	scanning bool
	busy     bool // installing
	scanReq  chan struct{}
	Wake     chan struct{}
	now      func() time.Time
}

func newWUMonitor(dir string) *wuMonitor { return newWUMonitorAt(dir, time.Now) }

func newWUMonitorAt(dir string, now func() time.Time) *wuMonitor {
	m := &wuMonitor{path: filepath.Join(dir, "winupdate.json"), scanReq: make(chan struct{}, 1), Wake: make(chan struct{}, 1), now: now}
	if b, err := os.ReadFile(m.path); err == nil {
		var st wuState
		if json.Unmarshal(b, &st) == nil {
			m.last, m.job = st.Last, st.Job
		}
	}
	m.resume()
	return m
}

// resume: the state of a job after the start of the agent.
func (m *wuMonitor) resume() {
	j := m.job
	if j == nil {
		return
	}
	now := m.now()
	switch j.State {
	case "running":
		j.State, j.Finished = "failed", now
		j.Message = "Установка прервана: агент или компьютер был перезапущен во время установки. Проверьте журнал Центра обновления Windows."
	case "rebooting":
		j.State = "done"
		if up := wuUptimeFn(); up > 0 && now.Add(-up).After(j.Finished) {
			j.Message = strings.TrimSpace(j.Message + " Компьютер перезагружен " + now.Add(-up).Local().Format("02.01.2006 15:04") + ".")
		}
	default:
		return
	}
	m.saveLocked()
}

func (m *wuMonitor) saveLocked() {
	b, _ := json.MarshalIndent(wuState{Last: m.last, Job: m.job}, "", "  ")
	if err := os.WriteFile(m.path, b, 0o600); err != nil {
		log.Printf("Обновления Windows: не удалось сохранить %s: %v", m.path, err)
	}
}

func (m *wuMonitor) wake() {
	select {
	case m.Wake <- struct{}{}:
	default:
	}
}

// Loop checks the updates every wuEvery and starts the scheduled job.
func (m *wuMonitor) Loop(stop <-chan struct{}) {
	next := m.now().Add(wuFirst)
	if m.last != nil && !m.last.CheckedAt.IsZero() {
		if n := m.last.CheckedAt.Add(wuEvery); n.After(next) {
			next = n
		}
	}
	t := time.NewTicker(wuTick)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		case <-m.scanReq:
			next = m.now()
		}
		if m.due() {
			m.install()
			next = m.now() // see what is left
			continue
		}
		if !m.now().Before(next) {
			m.scan()
			next = m.now().Add(wuEvery)
		}
	}
}

// scan asks Windows Update for the missing updates.
func (m *wuMonitor) scan() {
	m.mu.Lock()
	if m.busy {
		m.mu.Unlock()
		return
	}
	m.scanning = true
	m.mu.Unlock()
	m.wake()
	out, err := wuScanFn()
	res := parseWUScan(out, m.now())
	if res.Error == "" && err != nil && res.CheckedAt.IsZero() {
		res.Error = err.Error()
	}
	m.mu.Lock()
	m.scanning = false
	if res.Error != "" && m.last != nil {
		// keep the last good list, show the error
		keep := *m.last
		keep.Error = res.Error
		res = &keep
	}
	m.last = res
	m.saveLocked()
	m.mu.Unlock()
	if res.Error != "" {
		log.Printf("Обновления Windows: проверка не удалась: %s", res.Error)
	}
	m.wake()
}

// requestScan: the command «wu-scan».
func (m *wuMonitor) requestScan() string {
	select {
	case m.scanReq <- struct{}{}:
	default:
	}
	return "Проверка обновлений Windows запущена — займёт от одной до нескольких минут, результат придёт со следующими отчётами"
}

// parseWUArg: "at=<unix>;reboot=1;warn=15".
func parseWUArg(arg string, now time.Time) (*report.WUJob, error) {
	j := &report.WUJob{WarnMin: 15}
	for _, p := range strings.Split(arg, ";") {
		k, v, _ := strings.Cut(strings.TrimSpace(p), "=")
		switch k {
		case "at":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("неверное время установки")
			}
			j.At = time.Unix(n, 0).UTC()
		case "reboot":
			j.Reboot = v == "1"
		case "warn":
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 || n > 120 {
				return nil, fmt.Errorf("предупреждение пользователей — от 0 до 120 минут")
			}
			j.WarnMin = n
		}
	}
	switch {
	case j.At.IsZero():
		return nil, fmt.Errorf("не указано время установки")
	case j.At.Before(now.Add(-10 * time.Minute)):
		return nil, fmt.Errorf("время установки уже прошло")
	case j.At.After(now.Add(8 * 24 * time.Hour)):
		return nil, fmt.Errorf("установку можно запланировать не больше чем на неделю вперёд")
	}
	return j, nil
}

// schedule: the command «wu-install».
func (m *wuMonitor) schedule(id, arg string) (string, error) {
	now := m.now()
	j, err := parseWUArg(arg, now)
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.job != nil && (m.job.State == "running" || m.job.State == "rebooting") {
		return "", fmt.Errorf("обновления уже устанавливаются")
	}
	j.ID, j.State = id, "scheduled"
	m.job = j
	m.saveLocked()
	m.wake()
	what := "без перезагрузки"
	if j.Reboot {
		what = fmt.Sprintf("с перезагрузкой, если она нужна (пользователей предупредит за %d мин.)", j.WarnMin)
	}
	return "Установка обновлений Windows запланирована на " + j.At.Local().Format("02.01.2006 15:04") + " (время компьютера), " + what, nil
}

// cancel: the command «wu-cancel».
func (m *wuMonitor) cancel() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j := m.job
	if j == nil {
		return "", fmt.Errorf("установка обновлений не запланирована")
	}
	switch j.State {
	case "scheduled":
		j.State, j.Finished, j.Message = "cancelled", m.now(), "Отменено администратором"
	case "rebooting":
		out, err := wuAbortFn()
		if err != nil {
			return out, fmt.Errorf("перезагрузку отменить не удалось: %v", err)
		}
		j.State, j.Message = "done", strings.TrimSpace(j.Message+" Перезагрузка отменена администратором — она понадобится, чтобы обновления заработали.")
	case "running":
		return "", fmt.Errorf("обновления уже устанавливаются — прервать установку нельзя")
	default:
		return "", fmt.Errorf("установка обновлений не запланирована")
	}
	m.saveLocked()
	m.wake()
	return "Установка обновлений отменена", nil
}

// due: is it time to start the job (or has it been missed)?
func (m *wuMonitor) due() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	j := m.job
	if j == nil || j.State != "scheduled" || m.now().Before(j.At) {
		return false
	}
	if m.now().Sub(j.At) > wuMissed {
		j.State, j.Finished = "missed", m.now()
		j.Message = "Не выполнено: в назначенное время компьютер был выключен или агент не работал"
		m.saveLocked()
		m.wake()
		return false
	}
	return true
}

// Лёгкая сборка (light_on.go) обновления Windows только проверяет: установка,
// перезагрузка и отмена в exe не попадают (заглушки ниже).
func wuInstallHook() func() (string, error) {
	if Light {
		return func() (string, error) { return "", errWULight }
	}
	return wuInstallOS
}

func wuRebootHook() func(int, string) (string, error) {
	if Light {
		return func(int, string) (string, error) { return "", errWULight }
	}
	return wuRebootOS
}

func wuAbortHook() func() (string, error) {
	if Light {
		return func() (string, error) { return "", errWULight }
	}
	return wuAbortOS
}

var errWULight = fmt.Errorf("лёгкая версия агента обновления Windows не устанавливает")

// install runs the job.
func (m *wuMonitor) install() {
	m.mu.Lock()
	j := m.job
	j.State, j.Started = "running", m.now()
	m.busy = true
	m.saveLocked()
	m.mu.Unlock()
	m.wake()
	log.Printf("Обновления Windows: установка по заданию Zentrix CSL")
	out, err := wuInstallFn()
	r := parseWUInstall(out)
	m.mu.Lock()
	defer func() {
		m.busy = false
		m.saveLocked()
		m.mu.Unlock()
		m.wake()
	}()
	j.Finished, j.Installed, j.Failed, j.NeedReboot = m.now(), r.installed, r.failed, r.reboot
	switch {
	case r.err != "" || (err != nil && !r.ended):
		msg := r.err
		if msg == "" && err != nil {
			msg = err.Error()
		}
		j.State, j.Message = "failed", "Ошибка установки: "+msg
		log.Printf("Обновления Windows: %s", j.Message)
		return
	case r.found == 0:
		j.State, j.Message = "done", "Все обновления уже установлены"
		return
	}
	j.State = "done"
	j.Message = fmt.Sprintf("Установлено обновлений: %d", r.installed)
	if r.failed > 0 {
		j.Message += fmt.Sprintf(", не установлено: %d (%s)", r.failed, strings.Join(r.failedTitles, "; "))
	}
	log.Printf("Обновления Windows: %s, перезагрузка нужна: %v", j.Message, r.reboot)
	if !r.reboot {
		return
	}
	if !j.Reboot {
		j.Message += ". Нужна перезагрузка — её выбрали не выполнять автоматически"
		return
	}
	text := fmt.Sprintf("Zentrix CSL: установлены обновления Windows. Компьютер будет перезагружен через %d мин. Сохраните документы и закройте программы.", j.WarnMin)
	if j.WarnMin == 0 {
		text = "Zentrix CSL: установлены обновления Windows. Компьютер перезагружается."
	}
	if out, err := wuRebootFn(j.WarnMin, text); err != nil {
		j.Message += ". Перезагрузить не удалось: " + strings.TrimSpace(out+" "+err.Error())
		return
	}
	j.State, j.RebootAt = "rebooting", m.now().Add(time.Duration(j.WarnMin)*time.Minute)
	j.Message += fmt.Sprintf(". Перезагрузка в %s, пользователи предупреждены", j.RebootAt.Local().Format("15:04"))
}

// attach puts the state into the report.
func (m *wuMonitor) attach(rep *report.Report) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.last == nil && m.job == nil && !m.scanning {
		return
	}
	w := &report.WinUpdate{}
	if m.last != nil {
		*w = *m.last
	}
	w.Scanning = m.scanning
	if m.job != nil {
		j := *m.job
		w.Job = &j
	}
	rep.WinUpdate = w
}

// parseWUScan reads the output of the scan script.
func parseWUScan(out string, now time.Time) *report.WinUpdate {
	w := &report.WinUpdate{}
	ended := false
	for _, line := range strings.Split(out, "\n") {
		tag, kv := splitPSLine(line)
		switch tag {
		case "SRC":
			w.WSUS = kv["wsus"]
		case "LAST":
			if t, err := time.Parse(time.RFC3339Nano, kv["t"]); err == nil && t.After(w.LastInstall) {
				w.LastInstall, w.LastTitle = t.UTC(), kv["title"]
			}
		case "WU":
			if wuSkip(kv["title"], kv["kb"]) {
				continue
			}
			it := report.WUItem{Title: kv["title"], KB: kv["kb"], Severity: kv["sev"], Security: kv["sec"] == "1",
				Downloaded: kv["dl"] == "1" || strings.EqualFold(kv["dl"], "true"), Reboot: kv["rb"] != "" && kv["rb"] != "0"}
			if it.KB != "" && !strings.HasPrefix(it.KB, "KB") {
				it.KB = "KB" + strings.ReplaceAll(it.KB, ",", ",KB")
			}
			if n, err := strconv.ParseFloat(kv["size"], 64); err == nil {
				it.SizeMB = float64(int(n/(1<<20)*10+0.5)) / 10
			}
			if it.Severity == "Critical" || it.Severity == "Important" {
				it.Security = true
			}
			w.Pending++
			if it.Security {
				w.Security++
			}
			w.Items = append(w.Items, it)
		case "ERR":
			w.Error = wuErrText(kv["code"], kv["msg"])
		case "END":
			ended = true
		}
	}
	if !ended && w.Error == "" {
		w.Error = "проверка не завершилась (нет ответа от Центра обновления Windows)"
	}
	if w.Error == "" {
		w.CheckedAt = now.UTC()
	}
	sort.SliceStable(w.Items, func(i, j int) bool { return w.Items[i].Security && !w.Items[j].Security })
	if len(w.Items) > wuMaxItems {
		w.Items = w.Items[:wuMaxItems]
	}
	return w
}

// wuSkip: Defender definitions are installed several times a day by
// Windows itself — they are not «missing updates».
func wuSkip(title, kb string) bool {
	t := strings.ToLower(title)
	return strings.Contains(kb, "2267602") || strings.Contains(kb, "4052623") || strings.Contains(kb, "915597") ||
		strings.Contains(t, "security intelligence") || strings.Contains(t, "аналитики системы безопасности")
}

// wuErrText: the frequent Windows Update errors in plain words.
func wuErrText(code, msg string) string {
	known := map[string]string{
		"0x8024402C": "нет связи с серверами обновлений (прокси или DNS)",
		"0x80072EE2": "нет связи с серверами обновлений (истекло время ожидания)",
		"0x80072EFD": "нет связи с серверами обновлений",
		"0x80072EE7": "не удаётся найти сервер обновлений (DNS)",
		"0x8024401C": "сервер WSUS не отвечает",
		"0x80244022": "сервер WSUS недоступен (HTTP 503)",
		"0x80244018": "доступ к серверу обновлений запрещён (прокси)",
		"0x8024002E": "Центр обновления Windows отключён политикой",
		"0x80070422": "служба «Центр обновления Windows» отключена",
		"0x8024001E": "служба обновлений остановлена или компьютер выключается",
	}
	code = strings.ToUpper(strings.TrimSpace(code))
	code = strings.Replace(code, "0X", "0x", 1)
	msg = strings.TrimSpace(msg)
	if k, ok := known[code]; ok {
		return k + " (" + code + ")"
	}
	if code != "" && code != "0x" && !strings.Contains(msg, code) {
		msg = strings.TrimSpace(msg + " (" + code + ")")
	}
	if msg == "" {
		msg = "неизвестная ошибка"
	}
	return msg
}

type wuInstallResult struct {
	found, installed, failed int
	failedTitles             []string
	reboot, ended            bool
	err                      string
}

// parseWUInstall reads the output of the installation script.
func parseWUInstall(out string) wuInstallResult {
	var r wuInstallResult
	for _, line := range strings.Split(out, "\n") {
		tag, kv := splitPSLine(line)
		switch tag {
		case "FOUND":
			r.found, _ = strconv.Atoi(kv["n"])
		case "RES":
			switch kv["rc"] {
			case "2", "3":
				r.installed++
			default:
				r.failed++
				if len(r.failedTitles) < 3 {
					r.failedTitles = append(r.failedTitles, kv["title"])
				}
			}
		case "INST":
			r.reboot = kv["reboot"] == "1" || strings.EqualFold(kv["reboot"], "true")
		case "ERR":
			r.err = wuErrText(kv["code"], kv["msg"])
		case "END":
			r.ended = true
		}
	}
	return r
}

// splitPSLine: "TAG\tk=v\tk=v" → TAG, map.
func splitPSLine(line string) (string, map[string]string) {
	f := strings.Split(strings.TrimRight(line, "\r"), "\t")
	kv := map[string]string{}
	for _, p := range f[1:] {
		if i := strings.IndexByte(p, '='); i > 0 {
			kv[p[:i]] = strings.TrimSpace(p[i+1:])
		}
	}
	return strings.TrimSpace(f[0]), kv
}
