package agent

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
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

// SetBackupTasks stores the backup folders received from the administrator.
func SetBackupTasks(t []report.BackupTask) {
	tasksMu.Lock()
	defer tasksMu.Unlock()
	changed := !tasksOK || !sameTasks(tasks, t)
	tasks, tasksOK = append([]report.BackupTask(nil), t...), true
	if changed {
		b, _ := json.MarshalIndent(tasks, "", "  ")
		os.MkdirAll(Dir(), 0700)
		os.WriteFile(tasksPath(), b, 0600)
	}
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

// ScanBackupFolder finds the newest file in dir (recursively, up to depth 5).
func ScanBackupFolder(t report.BackupTask) report.Backup {
	b := report.Backup{Name: t.Name, Kind: "folder", Path: t.Path, MaxAgeH: t.MaxAgeHours}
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
		return b
	}
	if !st.IsDir() {
		// a single file (e.g. a backup archive that is overwritten daily)
		b.Last, b.Size, b.Files, b.Newest = st.ModTime().UTC(), uint64(st.Size()), 1, st.Name()
		return b
	}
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
		if mt := info.ModTime().UTC(); mt.After(b.Last) {
			b.Last, b.Newest = mt, strings.TrimPrefix(strings.TrimPrefix(p, root), string(os.PathSeparator))
		}
		return nil
	})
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
		k := t.Name + "|" + t.Path + "|" + t.Mask + "|" + strconv.Itoa(t.MaxAgeHours)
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
