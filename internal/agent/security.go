package agent

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Security monitoring of the server (agents 1.0.10+):
//   - every secEvery the OS part (security_windows.go) reads the Security log
//     (password guessing, lockouts, new users / group members, cleared logs),
//     Defender detections, administrator group members, shadow copies, RDP
//     settings and the list of shared folders;
//   - every canaryEvery bait files in the shared folders are checked: a
//     changed, renamed or deleted bait file is the earliest sign of
//     ransomware; the folders are also scanned (two levels) for ransom notes
//     and files with ransomware extensions.
//
// A tripped bait file wakes the report loop so the alert arrives in seconds.

const (
	secEvery      = 5 * time.Minute
	canaryEvery   = time.Minute
	ransomEvery   = 5 * time.Minute
	canaryRestore = 30 * time.Minute // a tripped bait file is created again after
	canaryRetry   = time.Hour        // a folder where the file could not be created
	secEventsKeep = 24 * time.Hour
	maxCanaries   = 12
	ransomScanCap = 4000 // entries per folder
)

// canaryPrefix: bait files start with "!" so that they are among the first
// files of the folder (ransomware usually walks folders in alphabetical
// order). The name contains the computer name: with DFS replication every
// server watches its own file. 1.0.193: бренд Zentrix CSL; приманки,
// созданные прежними версиями («!NetMonitor-canary…»), продолжают
// распознаваться (canaryPrefixOld) — иначе они теряли защиту.
const canaryPrefix = "!Zentrix CSL-canary"
const canaryPrefixOld = "!NetMonitor-canary"

func isCanaryName(n string) bool {
	return strings.HasPrefix(n, canaryPrefix) || strings.HasPrefix(n, canaryPrefixOld)
}

func canaryBase() string {
	h, _ := os.Hostname()
	h = strings.Map(func(r rune) rune {
		if r == '-' || r == '_' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			return r
		}
		return -1
	}, h)
	if h == "" {
		return canaryPrefix
	}
	return canaryPrefix + "-" + strings.ToUpper(h)
}

func canaryName() string { return canaryBase() + ".docx" }

const canaryText = "Zentrix CSL: контрольный файл для раннего обнаружения программ-шифровальщиков.\r\n" +
	"Не удаляйте и не изменяйте его. Если файл мешает, отключите контрольные файлы в настройках Zentrix CSL.\r\n" +
	"Zentrix CSL bait file for early ransomware detection. Please do not delete or modify.\r\n"

type canaryState struct {
	Path    string    `json:"path"`
	Sum     string    `json:"sum"`
	Size    int64     `json:"size"`
	State   string    `json:"state"` // ok | changed | renamed | deleted | error
	Info    string    `json:"info,omitempty"`
	Since   time.Time `json:"since,omitempty"`
	RetryAt time.Time `json:"retryAt,omitempty"`
}

// secMon: the active security monitor (set in Run) — remote commands
// (threat-heal) reach the threat findings through it. All access to the
// threat state goes under secMonitor.mu.
var secMon *secMonitor

// lanScanRequest — «📡 Сканировать сеть» (команда lan-scan): устанавливается
// в Run и отправляет сигнал сканеру сети (lanscan.go ScanNow). nil-safe:
// команды до запуска сканера просто отвечают «сканер не запущен».
var lanScanRequest func()

// proberPollHW — «poll-hw» (панель, 1.0.251): опросить устройство сейчас;
// назначается в Run рядом с lanScanRequest.
var proberPollHW func(id string) string

type secMonitor struct {
	mu       sync.Mutex
	opts     report.SecSettings
	osRep    *report.SecReport
	folders  []string
	canaries map[string]*canaryState // by folder
	events   []report.SecEvent       // bait file events
	ransom   []report.SecRansom
	ransomAt time.Time

	Wake chan struct{}

	statePath string
	collect   func() (*report.SecReport, []string) // nil: no OS collection

	// the local security log (seclog.go); nil in tests that do not need it
	slog      *secLog
	slState   *secLogState
	slPath    string
	optsSet   bool // the options of Zentrix CSL have arrived (filters are known)
	hide      func(path string)
	extraDirs func() []string // folders checked besides the shares

	// behaviour of the server and signs of malware (threat.go)
	threat        *threatMonitor
	collectThreat func(sinceMin int) *threatRaw // nil: no collection
	threatAt      time.Time
	fileChanges   int // files changed in the folders during the last ransomEvery
	// the light script check (1.0.128): every minute, so a new script
	// execution alerts within a minute instead of threatEvery.
	// inv = собрать полный инвентарь заданий планировщика (1.0.132, раз в 5 мин).
	collectScripts func(sinceMin int, inv bool) *threatRaw
	scriptAt       time.Time
	// the scheduled-task inventory (1.0.132): the last complete snapshot
	tasks   []report.SecTask
	tasksAt time.Time
	// tasksErr (41/2): текст ошибки последней попытки сбора (маркер TINF) —
	// уходит в отчёт, сервер отвечает reason=tasks-error вместо загадочного
	// no-inventory, и текст виден во вкладке «Шедулер».
	tasksErr string
	// user activity (1.0.129): denied-access events already counted
	denyRecs  map[int64]bool
	denyOrder []int64
	// denyTotals: сколько отказов всего накоплено по ключу пользователь|объект
	denyTotals map[string]int
}

func newSecMonitor() *secMonitor {
	m := &secMonitor{canaries: map[string]*canaryState{}, Wake: make(chan struct{}, 1),
		statePath: filepath.Join(Dir(), "canary.json"), collect: collectSecurityOS, hide: hideFile, extraDirs: extraCanaryDirs,
		slog: newSecLog(SecLogDir()), slPath: filepath.Join(Dir(), "seclog-state.json"),
		threat: newThreatMonitor(filepath.Join(Dir(), "threat-state.json")), collectThreat: collectThreatOS,
		collectScripts: collectScriptsOS, denyRecs: map[int64]bool{}}
	m.threat.inquire = inquireFn // автоматическое расследование находок (inquiry.go)
	m.load()
	m.slState, _ = loadSecLogState(m.slPath)
	if m.slState.KeepDays > 0 {
		m.slog.keepDays = m.slState.KeepDays
	}
	return m
}

func (m *secMonitor) load() {
	b, err := os.ReadFile(m.statePath)
	if err != nil {
		return
	}
	var list []*canaryState
	if json.Unmarshal(b, &list) == nil {
		for _, c := range list {
			m.canaries[filepath.Dir(c.Path)] = c
		}
	}
}

func (m *secMonitor) saveLocked() {
	var list []*canaryState
	for _, c := range m.canaries {
		list = append(list, c)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Path < list[j].Path })
	b, _ := json.MarshalIndent(list, "", "  ")
	os.MkdirAll(filepath.Dir(m.statePath), 0o755)
	os.WriteFile(m.statePath, b, 0o600)
}

// apply stores the options from the server.
func (m *secMonitor) apply(o *report.SecSettings) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if o == nil {
		o = &report.SecSettings{}
	}
	m.opts = *o
	m.optsSet = true
	if m.slog != nil {
		days := o.LogDays
		if days <= 0 {
			days = report.DefaultSecLogDays
		}
		if m.slState != nil && m.slState.KeepDays != days {
			m.slState.KeepDays = days
			m.slState.save(m.slPath)
		}
		m.slog.setKeep(days)
	}
}

// journal writes new notifications to the local security log.
func (m *secMonitor) journal(now time.Time) {
	m.mu.Lock()
	if m.slog == nil || m.slState == nil || !m.optsSet || m.opts.Off {
		m.mu.Unlock()
		return
	}
	snap := m.snapshotLocked()
	opts := m.opts
	var entries []report.SecLogEntry
	if snap != nil {
		before, _ := json.Marshal(m.slState)
		if m.osRep == nil {
			snap.Shadows = -1 // no OS data yet: do not compare the shadow copies
		}
		entries = secNotes(snap, opts, m.slState, now)
		after, _ := json.Marshal(m.slState)
		if string(before) != string(after) {
			m.slState.save(m.slPath)
		}
	}
	m.mu.Unlock()
	m.slog.write(entries)
	m.slog.prune(now, false)
}

// readLog answers a request of Zentrix CSL for the local log.
func (m *secMonitor) readLog(q *report.SecLogRequest) *report.SecLogData {
	if m.slog == nil {
		return &report.SecLogData{ID: q.ID, Entries: []report.SecLogEntry{}, Error: "журнал недоступен"}
	}
	d := m.slog.read(q.Days, q.Hidden, q.Max, time.Now())
	d.ID = q.ID
	return d
}

// Loop runs the checks until stop is closed.
func (m *secMonitor) Loop(stop <-chan struct{}) {
	if m.collect == nil {
		m.collect = func() (*report.SecReport, []string) { return nil, nil }
	}
	nextOS := time.Now().Add(30 * time.Second)
	nextTh := time.Now().Add(90 * time.Second)
	nextSc := time.Now().Add(45 * time.Second) // script check (1.0.128)
	t := time.NewTicker(canaryEvery)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		m.mu.Lock()
		off := m.opts.Off
		m.mu.Unlock()
		now := time.Now()
		if !off && !now.Before(nextOS) {
			nextOS = now.Add(secEvery)
			rep, shares := m.collect()
			m.mu.Lock()
			m.mergeUserAct(rep) // отказы в доступе: дедуп по RecordId, окно (1.0.129)
			if rep != nil {
				m.osRep = rep
			}
			if shares != nil || rep != nil {
				m.folders = shares
			}
			m.mu.Unlock()
		}
		if !off && !now.Before(nextTh) {
			nextTh = now.Add(threatEvery)
			m.runThreat(now)
		}
		m.runInquiry(now)
		if !off && !now.Before(nextSc) {
			nextSc = now.Add(time.Minute)
			m.runScripts(now)
		}
		m.check(now)
		m.journal(now)
	}
}

// runThreat collects the behaviour data and applies the rules; a new
// critical finding wakes the report loop.
func (m *secMonitor) runThreat(now time.Time) {
	m.mu.Lock()
	off := m.opts.Off || m.opts.ThreatOff || m.threat == nil || m.collectThreat == nil
	if off {
		if m.threat != nil {
			m.threat.activity, m.threat.states, m.threat.events = nil, nil, nil
		}
		m.mu.Unlock()
		return
	}
	since := 10
	if !m.threatAt.IsZero() {
		since = int(now.Sub(m.threatAt).Minutes()) + 2
	}
	m.mu.Unlock()
	raw := m.collectThreat(since)
	m.mu.Lock()
	defer m.mu.Unlock()
	if raw == nil {
		return
	}
	m.threatAt = now
	crit := func() map[string]bool {
		out := map[string]bool{}
		for _, f := range m.threat.findings() {
			if f.Sev == "critical" {
				out[f.Key] = true
			}
		}
		return out
	}
	before := crit()
	m.threat.update(raw, m.fileChanges, now)
	// Пути контроля (1.0.168): настройки Zentrix CSL — файл/задание/запись
	// реестра из списка существует = индикатор прошлого заражения. Обычный
	// конвейер находок: ключ watch:<hash>, дедупликация в addEvent.
	for _, f := range watchFindings(m.opts.WatchPaths, now) {
		m.threat.addEvent(f, now)
	}
	// turn on the process-creation audit when Zentrix CSL asks (every 6 h
	// while it is off: a domain policy may switch it off again)
	if m.opts.ProcAudit && m.threat.auditKnown && (!m.threat.procAudit || !m.threat.cmdLine) && now.Sub(m.threat.auditTried) > 6*time.Hour {
		m.threat.auditTried = now
		go func() {
			if err := enableProcAudit(); err != nil {
				log.Printf("Не удалось включить аудит создания процессов: %v", err)
			} else {
				log.Printf("Включён аудит создания процессов с командной строкой")
			}
		}()
	}
	for k := range crit() {
		if !before[k] {
			log.Printf("Признаки вредоносной программы: %s", k)
			select {
			case m.Wake <- struct{}{}:
			default:
			}
			break
		}
	}
}

// runInquiry (1.0.288): автоматическое расследование новых серьёзных находок
// (inquiry.go). Скрипт читает журналы без блокировки монитора; находка,
// получившая факты, будит цикл отчётов — тревога уходит уже с ними.
func (m *secMonitor) runInquiry(now time.Time) {
	m.mu.Lock()
	if m.threat == nil || m.threat.inquire == nil {
		m.mu.Unlock()
		return
	}
	qs := m.threat.inquiryQueue(now)
	inquire, hist := m.threat.inquire, m.threat.logonHist
	m.mu.Unlock()
	if len(qs) == 0 {
		return
	}
	for _, q := range qs {
		raw := inquire(q)
		var h []report.LogonEvent
		if hist != nil {
			h = hist()
		}
		m.mu.Lock()
		m.threat.attachInquiry(q, raw, h, time.Now())
		m.threat.save()
		m.mu.Unlock()
		log.Printf("Автоматическое расследование находки %s: готово", q.Key)
	}
	select {
	case m.Wake <- struct{}{}:
	default:
	}
}

// runScripts (1.0.128): a light script-execution check every minute — a new
// script raises its alert within a minute instead of threatEvery; the heavy
// snapshot of runThreat keeps its own5-minute cadence.
func (m *secMonitor) runScripts(now time.Time) {
	m.mu.Lock()
	off := m.opts.Off || m.opts.ThreatOff || m.threat == nil || m.collectScripts == nil
	if off {
		m.mu.Unlock()
		return
	}
	since := 2
	if !m.scriptAt.IsZero() {
		since = int(now.Sub(m.scriptAt).Minutes()) + 2 // overlap: the events are deduped by key
	}
	inv := m.tasksAt.IsZero() || now.Sub(m.tasksAt) >= 5*time.Minute
	m.mu.Unlock()
	raw := m.collectScripts(since, inv)
	m.mu.Lock()
	defer m.mu.Unlock()
	if raw == nil {
		return
	}
	m.scriptAt = now
	if inv && raw.TasksOK {
		m.tasks = raw.Tasks // полный снимок (возможно, пустой — заданий нет)
		m.tasksAt = now
		m.tasksErr = "" // успешный снимок стирает прошлую ошибку
	} else if inv && raw.TasksErr != "" {
		m.tasksErr = raw.TasksErr // обе попытки (cmdlet и COM) упали
	}
	before := map[string]bool{}
	for _, f := range m.threat.findings() {
		if f.Sev == "critical" {
			before[f.Key] = true
		}
	}
	for _, c := range raw.Cmds {
		if c.PPID != 0 && c.PPID == m.threat.selfPID || m.threat.selfExe != "" && strings.EqualFold(c.Parent, m.threat.selfExe) {
			continue // our own collector scripts
		}
		m.threat.scriptEvent(c, parentBase(c, nil), now)
	}
	for _, f := range m.threat.findings() {
		if f.Kind == "script" && f.Sev == "critical" && !before[f.Key] {
			log.Printf("Признаки вредоносной программы: %s", f.Key)
			select {
			case m.Wake <- struct{}{}:
			default:
			}
			break
		}
	}
}

// folderList: the shares plus the extra folders, without duplicates.
func (m *secMonitor) folderListLocked() []string {
	seen := map[string]bool{}
	var out []string
	add := func(f string) {
		f = filepath.Clean(strings.TrimSpace(f))
		k := strings.ToLower(f)
		if f == "" || f == "." || seen[k] || len(out) >= maxCanaries {
			return
		}
		// not the root of a drive: users rarely see it, and some tools
		// complain about files there
		if len(f) <= 3 && strings.HasSuffix(f, `:\`) {
			return
		}
		seen[k] = true
		out = append(out, f)
	}
	for _, f := range m.folders {
		add(f)
	}
	if m.extraDirs != nil {
		for _, f := range m.extraDirs() {
			add(f)
		}
	}
	return out
}

// check verifies the bait files and, periodically, scans the folders for
// signs of encryption.
func (m *secMonitor) check(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.opts.Off || m.opts.CanaryOff {
		if len(m.canaries) > 0 {
			for k, c := range m.canaries {
				if c.State == "ok" {
					os.Remove(c.Path)
				}
				delete(m.canaries, k)
			}
			m.saveLocked()
		}
		m.ransom = nil
		return
	}
	folders := m.folderListLocked()
	want := map[string]bool{}
	changed, tripped := false, false
	for _, f := range folders {
		want[f] = true
		c := m.canaries[f]
		if c == nil || (c.State != "ok" && !c.RetryAt.IsZero() && !now.Before(c.RetryAt)) {
			if st, err := os.Stat(f); err != nil || !st.IsDir() {
				continue
			}
			c = m.createCanary(f, now)
			m.canaries[f] = c
			changed = true
			continue
		}
		if c.State != "ok" {
			continue
		}
		state, info := inspectCanary(c)
		if state == "ok" {
			continue
		}
		c.State, c.Info, c.Since, c.RetryAt = state, info, now, now.Add(canaryRestore)
		changed, tripped = true, true
		m.events = append(m.events, report.SecEvent{Time: now.UTC(), Kind: "canary", Detail: c.Path + ": " + canaryStateText(state, info)})
		log.Printf("Контрольный файл %s: %s", c.Path, canaryStateText(state, info))
	}
	for f, c := range m.canaries {
		if !want[f] {
			if c.State == "ok" {
				os.Remove(c.Path)
			}
			delete(m.canaries, f)
			changed = true
		}
	}
	// keep the events of the last 24 hours
	keep := m.events[:0]
	for _, e := range m.events {
		if now.Sub(e.Time) < secEventsKeep {
			keep = append(keep, e)
		}
	}
	m.events = keep
	if changed {
		m.saveLocked()
	}
	if now.Sub(m.ransomAt) >= ransomEvery || tripped {
		m.ransomAt = now
		var found []report.SecRansom
		recent := 0
		for _, f := range folders {
			r, n := scanRansom(f, now)
			recent += n
			if r != nil {
				found = append(found, *r)
			}
		}
		m.fileChanges = recent
		if len(found) > len(m.ransom) {
			tripped = true
		}
		m.ransom = found
	}
	if tripped {
		select {
		case m.Wake <- struct{}{}:
		default:
		}
	}
}

func (m *secMonitor) createCanary(folder string, now time.Time) *canaryState {
	p := filepath.Join(folder, canaryName())
	token := make([]byte, 16)
	rand.Read(token)
	data := []byte(canaryText + "ID: " + hex.EncodeToString(token) + "\r\n")
	c := &canaryState{Path: p, Since: now}
	// remnants of an old bait file (also renamed by ransomware) + переход на
	// бренд 1.0.193: прежняя приманка «!NetMonitor-canary…» этого сервера
	// заменяется новой (Zentrix CSL) — старое имя больше не отслеживается
	pre := strings.ToLower(canaryBase() + ".")
	oldBase := strings.ToLower(strings.Replace(canaryBase(), strings.ToLower(canaryPrefix), strings.ToLower(canaryPrefixOld), 1) + ".")
	if ents, err := os.ReadDir(folder); err == nil {
		for _, e := range ents {
			if e.IsDir() {
				continue
			}
			ln := strings.ToLower(e.Name())
			if strings.HasPrefix(ln, pre) || strings.HasPrefix(ln, oldBase) {
				os.Remove(filepath.Join(folder, e.Name()))
			}
		}
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		c.State, c.Info, c.RetryAt = "error", simplifyFsErr(err), now.Add(canaryRetry)
		return c
	}
	if m.hide != nil {
		m.hide(p)
	}
	sum := sha256.Sum256(data)
	c.Sum, c.Size, c.State = hex.EncodeToString(sum[:]), int64(len(data)), "ok"
	return c
}

func simplifyFsErr(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i > 0 {
		s = s[i+2:]
	}
	return s
}

// inspectCanary compares the bait file with what was written.
func inspectCanary(c *canaryState) (string, string) {
	b, err := os.ReadFile(c.Path)
	if err != nil {
		if !os.IsNotExist(err) {
			if st, e2 := os.Stat(c.Path); e2 == nil && st.Size() == c.Size {
				return "ok", "" // locked for reading (e.g. an antivirus scan): not a sign
			}
		}
		// renamed? (ransomware appends its extension)
		dir := filepath.Dir(c.Path)
		own := filepath.Base(c.Path)
		base := strings.TrimSuffix(own, filepath.Ext(own)) + "."
		if ents, err := os.ReadDir(dir); err == nil {
			for _, e := range ents {
				n := e.Name()
				if n != own && strings.HasPrefix(strings.ToLower(n), strings.ToLower(base)) {
					return "renamed", n
				}
			}
		}
		return "deleted", ""
	}
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) == c.Sum {
		return "ok", ""
	}
	info := ""
	if entropy(b) > 7.2 {
		info = "содержимое похоже на зашифрованное"
	}
	return "changed", info
}

func canaryStateText(state, info string) string {
	switch state {
	case "changed":
		s := "файл изменён"
		if info != "" {
			s += " (" + info + ")"
		}
		return s
	case "renamed":
		return "файл переименован в «" + info + "»"
	case "deleted":
		return "файл удалён"
	}
	return state
}

// entropy is the Shannon entropy in bits per byte (encrypted data ≈ 8).
func entropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var cnt [256]int
	for _, c := range b {
		cnt[c]++
	}
	e := 0.0
	n := float64(len(b))
	for _, c := range cnt {
		if c > 0 {
			p := float64(c) / n
			e -= p * math.Log2(p)
		}
	}
	return e
}

var (
	// ransom notes left by common ransomware families
	ransomNoteRe = regexp.MustCompile(`(?i)^(` +
		`how[ _-]?to[ _-]?(decrypt|restore|recover|back)[a-z _-]*|` +
		`(read[ _-]?me|readme)[ _-]?(to[ _-]?)?(decrypt|restore|recover|now|for[ _-]?decrypt)[a-z _-]*|` +
		`!+[ _-]?read[ _-]?me[ _-]?!*|_readme|restore[ _-]?(my[ _-]?|your[ _-]?)?files[a-z _-]*|` +
		`decrypt[ _-]?(instructions?|files?|info)[a-z _-]*|recovery[ _-]?(instructions?|note|manual)[a-z _-]*|` +
		`your[ _-]?files[ _-]?are[ _-]?encrypted[a-z _-]*|files[ _-]?encrypted[a-z _-]*|` +
		`как[ _-]?расшифровать[а-я _-]*|восстановление[ _-]?файлов[а-я _-]*` +
		`)\.(txt|hta|html?)$`)
	// extensions appended by common ransomware (and the Phobos/Dharma pattern
	// file.ext.id[XXXXXXXX-1234].[mail].ext)
	ransomExtRe = regexp.MustCompile(`(?i)(\.(locked|encrypted|enc[0-9]?|crypt|crypted|cry|crypz|cryp1|locky|zepto|lockbit|ryk|conti|` +
		`phobos|makop|devos|eking|elbie|eight|harma|dharma|wallet|onion|cerber[0-9]?|wncry|wnry|wcry|petya|djvu|stop|` +
		`hive|blackcat|alphv|royal|akira|babuk|medusa|play|rhysida|8base|nokoyawa|qilin|lockfile|nefilim|egregor|maze|` +
		`clop|cl0p|ragnar|avaddon|darkside|sodinokibi|revil|matrix|globeimposter|crysis|java|arena|adobe|bip|combo|` +
		`gamma|bkp|heets|deal|zzzzz|xtbl|vault|micro|ecc|ezz|exx|aaa|abc|ccc|vvv|xyz|zzz|r5a|0x0|1999|bleep|crinf|` +
		`kraken|darkness|nochance|kimcilware|rokku|magic|lol!|omg!|good|fun|gws|btc|ctbl|ctb2|odin|thor|aesir|zzzzz|` +
		`id-[0-9a-f]{8})$|\.id\[[0-9a-f]{8}-[0-9]{4}\]\.\[[^\]]+\]\.[a-z0-9]+$|\.id-[0-9a-f]{8}\.\[[^\]]+\]\.[a-z0-9]+$)`)
)

// scanRansom looks at two levels of a folder for ransom notes, files with
// ransomware extensions, recently changed documents whose content no longer
// matches their format (encrypted) and many files with the same new
// extension appended to a document extension. It also returns how many
// files were changed during the last ransomEvery (activity of the folder).
func scanRansom(dir string, now time.Time) (*report.SecRansom, int) {
	r := &report.SecRansom{Folder: dir}
	seen, recent, checked := 0, 0, 0
	newExt := map[string]int{}
	var walk func(d string, depth int)
	walk = func(d string, depth int) {
		ents, err := os.ReadDir(d)
		if err != nil {
			return
		}
		for _, e := range ents {
			if seen >= ransomScanCap {
				return
			}
			seen++
			n := e.Name()
			if e.IsDir() {
				if depth < 1 && !strings.HasPrefix(n, ".") && !strings.HasPrefix(n, "$") {
					walk(filepath.Join(d, n), depth+1)
				}
				continue
			}
			if isCanaryName(n) {
				continue
			}
			p := filepath.Join(d, n)
			switch {
			case ransomNoteRe.MatchString(n):
				if len(r.Notes) < 5 {
					r.Notes = append(r.Notes, p)
				}
			case ransomExtRe.MatchString(n):
				r.EncFiles++
				if len(r.Samples) < 5 {
					r.Samples = append(r.Samples, p)
				}
			default:
				if m := appendedExtRe.FindStringSubmatch(n); m != nil && !benignExt[strings.ToLower(m[2])] {
					newExt[strings.ToLower(m[2])]++
				}
			}
			info, err := e.Info()
			if err != nil {
				continue
			}
			if age := now.Sub(info.ModTime()); age < ransomEvery && age > -time.Minute {
				recent++
				if checked < 100 && info.Size() >= 512 {
					if want := fileMagic(n); want != nil {
						checked++
						if garbled(p, want) {
							r.Garbled++
							if len(r.GarbledSamples) < 5 {
								r.GarbledSamples = append(r.GarbledSamples, p)
							}
						}
					}
				}
			}
		}
	}
	walk(dir, 0)
	for ext, c := range newExt {
		if c > r.NewExtFiles {
			r.NewExt, r.NewExtFiles = ext, c
		}
	}
	// a single file with a suspicious extension happens (".bkp", ".enc"
	// archives); several of them or a ransom note is a sign
	if len(r.Notes) == 0 && r.EncFiles < 5 && r.Garbled < 3 && r.NewExtFiles < 20 {
		return nil, recent
	}
	if r.NewExtFiles < 20 {
		r.NewExt, r.NewExtFiles = "", 0
	}
	if r.Garbled < 3 {
		r.Garbled, r.GarbledSamples = 0, nil
	}
	return r, recent
}

var (
	// report.xlsx.k8j2d: an unknown extension appended to a document
	appendedExtRe = regexp.MustCompile(`(?i)^.+\.(docx?|xlsx?|xlsm|pptx?|pdf|jpe?g|png|txt|rtf|odt|ods|csv|xml|1cd|dbf|mdb|accdb|zip|rar|7z|sql|dwg|psd|cdr|tiff?|bmp|vsdx?|msg|eml|pst|mp4|avi|mov|bak)\.([a-z0-9_-]{2,16})$`)
	benignExt     = map[string]bool{"bak": true, "old": true, "tmp": true, "temp": true, "orig": true, "backup": true, "lnk": true, "zip": true, "7z": true, "rar": true, "gz": true, "pdf": true, "txt": true,
		"sig": true, "p7s": true, "p7m": true, "sgn": true, "part": true, "crdownload": true, "download": true, "copy": true, "sav": true, "xml": true, "xmp": true, "md5": true, "sha256": true, "url": true, "1": true, "2": true, "3": true}
)

// fileMagic: the first bytes a document of this type starts with.
func fileMagic(name string) [][]byte {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".docx", ".xlsx", ".xlsm", ".pptx", ".odt", ".ods", ".zip", ".vsdx":
		return [][]byte{[]byte("PK\x03\x04"), []byte("PK\x05\x06")}
	case ".doc", ".xls", ".ppt", ".msg", ".vsd":
		return [][]byte{{0xD0, 0xCF, 0x11, 0xE0}}
	case ".pdf":
		return [][]byte{[]byte("%PDF")}
	case ".jpg", ".jpeg":
		return [][]byte{{0xFF, 0xD8, 0xFF}}
	case ".png":
		return [][]byte{{0x89, 'P', 'N', 'G'}}
	case ".rar":
		return [][]byte{[]byte("Rar!")}
	case ".7z":
		return [][]byte{{'7', 'z', 0xBC, 0xAF}}
	case ".gif":
		return [][]byte{[]byte("GIF8")}
	}
	return nil
}

// garbled: the file does not start like its format and looks random — the
// typical result of encryption (a password-protected Office file is an OLE
// container with low entropy at the start and is not counted).
func garbled(path string, want [][]byte) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	b := make([]byte, 4096)
	n, _ := io.ReadFull(f, b)
	b = b[:n]
	if n < 512 {
		return false
	}
	for _, w := range want {
		if bytes.HasPrefix(b, w) {
			return false
		}
	}
	return entropy(b) > 7.2
}

// attach puts the latest security data into the report; notifications
// hidden by the noise filters of Zentrix CSL are left out (they are only in
// the local log, marked as hidden).
// mergeUserAct (1.0.129): denied-access events arrive raw (RecordId, time,
// user, object); count each event once, aggregate the new ones per object
// and user, and alert when the same object is refused repeatedly.
// Called with m.mu held.
func (m *secMonitor) mergeUserAct(r *report.SecReport) {
	if r == nil {
		return
	}
	raw := r.DenyRaw
	r.DenyRaw = nil
	if len(raw) == 0 {
		return
	}
	if m.denyRecs == nil {
		m.denyRecs = map[int64]bool{}
	}
	type agg struct {
		user, path  string
		n           int
		first, last time.Time
	}
	by := map[string]*agg{}
	for _, e := range raw {
		if e.Rec == 0 || e.Obj == "" || m.denyRecs[e.Rec] {
			continue
		}
		m.denyRecs[e.Rec] = true
		m.denyOrder = append(m.denyOrder, e.Rec)
		k := strings.ToLower(e.User) + "\x00" + strings.ToLower(e.Obj)
		a := by[k]
		if a == nil {
			a = &agg{user: e.User, path: e.Obj}
			by[k] = a
		}
		a.n++
		if !e.T.IsZero() && (a.first.IsZero() || e.T.Before(a.first)) {
			a.first = e.T
		}
		if e.T.After(a.last) {
			a.last = e.T
		}
	}
	if len(m.denyOrder) > 6000 {
		half := len(m.denyOrder) / 2
		for _, rec := range m.denyOrder[:half] {
			delete(m.denyRecs, rec)
		}
		m.denyOrder = append([]int64(nil), m.denyOrder[half:]...)
	}
	if m.denyTotals == nil {
		m.denyTotals = map[string]int{}
	}
	for _, a := range by {
		r.Denies = append(r.Denies, report.SecDeny{User: a.user, Path: a.path, Count: a.n, First: a.first, Last: a.last, Win: r.At})
		k := strings.ToLower(a.user) + "\x00" + strings.ToLower(a.path)
		if len(m.denyTotals) >= 1000 {
			m.denyTotals = map[string]int{} // пересчёт с нуля, чтобы карта не росла бесконечно
		}
		m.denyTotals[k] += a.n
		if m.denyTotals[k] >= 3 && m.threat != nil {
			m.threat.accessEvent(a.user, a.path, m.denyTotals[k], a.first, a.last, time.Now())
		}
	}
}

func (m *secMonitor) attach(rep *report.Report) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.opts.Off {
		return
	}
	s := m.snapshotLocked()
	if s == nil {
		return
	}
	report.FilterSecReport(s, m.opts.Filters)
	rep.Security = s
}

// snapshotLocked: a copy of the current security data (nil = nothing yet).
func (m *secMonitor) snapshotLocked() *report.SecReport {
	var s report.SecReport
	if m.osRep != nil {
		s = *m.osRep
		s.Attacks = append([]report.SecFail(nil), m.osRep.Attacks...)
		s.Logons = append([]report.SecLogon(nil), m.osRep.Logons...)
		s.Events = append([]report.SecEvent(nil), m.osRep.Events...)
		s.Denies = append([]report.SecDeny(nil), m.osRep.Denies...)
		s.Shares = append([]report.SecShare(nil), m.osRep.Shares...)
	} else {
		if len(m.canaries) == 0 && len(m.events) == 0 && len(m.ransom) == 0 && m.tasksAt.IsZero() && m.tasksErr == "" && (m.threat == nil || m.threat.activity == nil && len(m.threat.events) == 0) {
			return nil
		}
		s.Shadows = -1
	}
	s.Events = append(s.Events, m.events...)
	for _, c := range m.canaries {
		s.Canaries = append(s.Canaries, report.SecCanary{Path: c.Path, State: c.State, Info: c.Info, Since: c.Since.UTC()})
	}
	sort.Slice(s.Canaries, func(i, j int) bool { return s.Canaries[i].Path < s.Canaries[j].Path })
	s.Ransom = append([]report.SecRansom(nil), m.ransom...)
	if m.threat != nil && !m.opts.ThreatOff {
		if a := m.threat.activity; a != nil {
			c := *a
			s.Activity = &c
		}
		s.Threats = m.threat.findings()
	}
	if !m.tasksAt.IsZero() {
		// после if/else: копия osRep выше не должна затирать инвентарь
		s.Tasks = append([]report.SecTask(nil), m.tasks...)
		s.TasksAt = m.tasksAt
	}
	if m.tasksErr != "" {
		// ошибка сбора (41/2): без неё отчёт без TasksAt выглядит как «данных
		// нет», и сервер отвечает no-inventory, не называя причину
		s.TasksErr = m.tasksErr
	}
	return &s
}
