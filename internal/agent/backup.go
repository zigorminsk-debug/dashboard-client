package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

// Backup folder checks: the administrator sends a list of folders with
// backups; the agent finds the newest file in each folder and reports its
// age so that a stale backup raises an alarm.

var (
	tasksMu sync.Mutex
	tasks   []report.BackupTask
	tasksOK bool // tasks were loaded/received at least once
)

func tasksPath() string { return filepath.Join(Dir(), "tasks.json") }

func loadTasks() {
	tasksMu.Lock()
	defer tasksMu.Unlock()
	if tasksOK {
		return
	}
	b, err := os.ReadFile(tasksPath())
	if err == nil && json.Unmarshal(b, &tasks) == nil {
		tasksOK = true
	}
}

// SetBackupTasks stores the backup folders received from the administrator
// and reports whether the list has changed.
func SetBackupTasks(t []report.BackupTask) bool {
	tasksMu.Lock()
	defer tasksMu.Unlock()
	changed := !tasksOK || !sameTasks(tasks, t)
	tasks, tasksOK = append([]report.BackupTask(nil), t...), true
	if changed {
		b, _ := json.MarshalIndent(tasks, "", "  ")
		os.MkdirAll(Dir(), 0700)
		os.WriteFile(tasksPath(), b, 0600)
	}
	return changed
}

func sameTasks(a, b []report.BackupTask) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func currentTasks() ([]report.BackupTask, bool) {
	loadTasks()
	tasksMu.Lock()
	defer tasksMu.Unlock()
	return append([]report.BackupTask(nil), tasks...), tasksOK
}

// matchMask reports whether name matches one of the ;-separated masks
// (case-insensitive). An empty mask matches everything.
func matchMask(name, mask string) bool {
	mask = strings.TrimSpace(mask)
	if mask == "" || mask == "*" || mask == "*.*" {
		return true
	}
	n := strings.ToLower(name)
	for _, m := range strings.FieldsFunc(mask, func(r rune) bool { return r == ';' || r == ',' || r == ' ' }) {
		if ok, _ := filepath.Match(strings.ToLower(m), n); ok {
			return true
		}
	}
	return false
}

var errScanLimit = errors.New("limit")

// namePattern groups backup files of one series: digits (dates, times,
// counters) are replaced, so "base_2026-11-28.bak" and "base_2026-11-29.bak"
// have the same pattern while "other_2026-11-29.bak" does not.
func namePattern(name string) string {
	var sb strings.Builder
	digit := false
	for _, r := range strings.ToLower(name) {
		if unicode.IsDigit(r) {
			if !digit {
				sb.WriteByte('#')
			}
			digit = true
			continue
		}
		digit = false
		sb.WriteRune(r)
	}
	return sb.String()
}

type fileStat struct {
	mt   time.Time
	size uint64
}

// growingFor: a newest file changed less than this ago may still be written.
const growingFor = 3 * time.Minute

// ScanBackupFolder finds the newest file in dir (recursively, up to depth 5),
// its size and the usual size of earlier files of the same series.
func ScanBackupFolder(t report.BackupTask) report.Backup {
	b := report.Backup{Name: t.Name, Kind: "folder", Path: t.Path, MaxAgeH: t.MaxAgeHours, MinMB: t.MinMB}
	if b.Name == "" {
		b.Name = t.Path
	}
	root := filepath.Clean(strings.TrimSpace(t.Path))
	st, err := os.Stat(root)
	if err != nil {
		if os.IsNotExist(err) {
			b.Error = "папка не найдена"
		} else {
			b.Error = "нет доступа: " + err.Error()
		}
		if strings.HasPrefix(root, `\\`) {
			b.Error += " — агент работает от имени системы (LocalSystem): на сетевом хранилище дайте доступ на чтение учётной записи компьютера (ИМЯ-ПК$) или группе «Компьютеры домена»"
		}
		return b
	}
	if free, total, err := winapi.DiskSpace(root); err == nil && total > 0 {
		b.Free, b.Total = free, total
	}
	if !st.IsDir() {
		// a single file (e.g. a backup archive that is overwritten daily)
		b.Last, b.Size, b.Files, b.Newest = st.ModTime().UTC(), uint64(st.Size()), 1, st.Name()
		b.NewestSize, b.Sized, b.Growing = b.Size, true, time.Since(st.ModTime()) < growingFor
		return b
	}
	// the 8 newest files of every name pattern (bounded memory)
	series := map[string][]fileStat{}
	newestPattern := ""
	deadline := time.Now().Add(60 * time.Second)
	entries := 0
	baseDepth := strings.Count(root, string(os.PathSeparator))
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // skip unreadable entries
		}
		entries++
		if entries > 300000 || time.Now().After(deadline) {
			return errScanLimit
		}
		if d.IsDir() {
			if strings.Count(p, string(os.PathSeparator))-baseDepth >= 5 {
				return filepath.SkipDir
			}
			return nil
		}
		if !matchMask(d.Name(), t.Mask) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		b.Files++
		b.Size += uint64(info.Size())
		mt, size := info.ModTime().UTC(), uint64(info.Size())
		if mt.After(b.Last) {
			b.Last, b.Newest, b.NewestSize = mt, strings.TrimPrefix(strings.TrimPrefix(p, root), string(os.PathSeparator)), size
			newestPattern = namePattern(d.Name())
		}
		pat := namePattern(d.Name())
		if l, ok := series[pat]; ok || len(series) < 5000 {
			l = append(l, fileStat{mt, size})
			if len(l) > 8 {
				sort.Slice(l, func(i, j int) bool { return l[i].mt.After(l[j].mt) })
				l = l[:8]
			}
			series[pat] = l
		}
		return nil
	})
	if b.Files > 0 {
		b.Sized, b.Growing = true, time.Since(b.Last) < growingFor
		b.TypicalSize, b.Similar = typicalSize(series[newestPattern], b.Last)
	}
	if err == errScanLimit {
		b.Message = "папка слишком большая, просмотрена частично"
	}
	if b.Files == 0 {
		if t.Mask != "" {
			b.Error = "нет файлов по маске " + t.Mask
		} else {
			b.Error = "папка пуста"
		}
	}
	return b
}

type scanCache struct {
	at  time.Time
	res report.Backup
}

var (
	scanMu    sync.Mutex
	scanned   = map[string]scanCache{}
	scanEvery = 30 * time.Minute
)

// scanBackups checks all folder tasks; results are cached for 30 minutes
// (large backup folders are expensive to walk), errors for 5 minutes.
func scanBackups() ([]report.Backup, bool) {
	ts, ok := currentTasks()
	var out []report.Backup
	keep := map[string]bool{}
	for _, t := range ts {
		if isVinchinTask(t) { // задания Vinchin опрашивает vinchin.go
			continue
		}
		k := t.Name + "|" + t.Path + "|" + t.Mask + "|" + strconv.Itoa(t.MaxAgeHours) + "|" + strconv.Itoa(t.MinMB)
		keep[k] = true
		scanMu.Lock()
		c, hit := scanned[k]
		scanMu.Unlock()
		ttl := scanEvery
		if c.res.Error != "" {
			ttl = 5 * time.Minute
		}
		if !hit || time.Since(c.at) >= ttl {
			c = scanCache{at: time.Now(), res: ScanBackupFolder(t)}
			scanMu.Lock()
			scanned[k] = c
			scanMu.Unlock()
		}
		out = append(out, c.res)
	}
	scanMu.Lock()
	for k := range scanned {
		if !keep[k] {
			delete(scanned, k)
		}
	}
	scanMu.Unlock()
	return out, ok
}

// resetScanCache forces fresh folder scans (used by the "refresh" command).
func resetScanCache() {
	scanMu.Lock()
	scanned = map[string]scanCache{}
	scanMu.Unlock()
}

// typicalSize is the median size of the files of a series that are older
// than the newest one (up to 7 of them).
func typicalSize(l []fileStat, newest time.Time) (uint64, int) {
	var sizes []uint64
	for _, f := range l {
		if f.mt.Before(newest) {
			sizes = append(sizes, f.size)
		}
	}
	if len(sizes) > 7 {
		sizes = sizes[:7]
	}
	if len(sizes) < 2 {
		return 0, len(sizes)
	}
	sort.Slice(sizes, func(i, j int) bool { return sizes[i] < sizes[j] })
	return sizes[len(sizes)/2], len(sizes)
}

// taskBackup turns a Task Scheduler record (TASK section of the collector
// script) into a backup state. Only the exit code is known: a script that
// "succeeds" without making a copy is caught by a folder check.
func taskBackup(kv map[string]string) report.Backup {
	name := kv["name"]
	b := report.Backup{Name: "Задание: " + name, Kind: "task", Path: kv["path"], NoAge: true, Result: "Success"}
	b.LastRun, _ = time.Parse(time.RFC3339, kv["lastrun"])
	b.Next, _ = time.Parse(time.RFC3339, kv["next"])
	b.LastRun, b.Next = b.LastRun.UTC(), b.Next.UTC()
	if m, err := strconv.Atoi(strings.TrimSpace(kv["missed"])); err == nil && m > 0 {
		b.Missed = m
	}
	code, err := strconv.ParseInt(strings.TrimSpace(kv["res"]), 10, 64)
	if err != nil {
		code = 0
	}
	c := uint32(code)
	switch {
	case c == 0:
	case c == 0x41301: // SCHED_S_TASK_RUNNING
		b.Message = "выполняется сейчас"
	case c == 0x41306 || c == 0x8004131F: // terminated by the user / already running
		b.Result, b.Message = "Warning", "прошлый запуск был прерван или пропущен (задание ещё выполнялось)"
	case kv["robo"] == "1" && c < 8: // robocopy: 1-7 mean files were copied
	default:
		b.Result, b.Code = "Failed", fmt.Sprintf("0x%X", c)
		if c < 0x10000 {
			b.Code = strconv.Itoa(int(c))
		}
		b.Message = "код завершения " + b.Code
		if c == 0x80070002 || c == 2 {
			b.Message += " (файл скрипта или программа не найдены)"
		} else if c == 0x80070005 {
			b.Message += " (отказано в доступе)"
		}
	}
	if b.Result == "Success" {
		b.Last = b.LastRun
	}
	return b
}
