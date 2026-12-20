package admin

import (
	"context"
	"errors"
	"log"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/updater"
)

// Integrity of the agent executables (security audit A-13). Agents 1.0.25+
// report the SHA-256 of their own file; Zentrix CSL compares it with
// SHA256SUMS.txt of the official release of that version (signed for
// 1.0.24+). A mismatch means the file on the client server was replaced or
// modified — the alert «файл агента не совпадает с официальным релизом».
//
// Versions without a published release (test builds of branches, a draft
// waiting for its signature) are not checked. The sums are downloaded in the
// background and cached; failures are retried after 30 minutes.

type exeHashEntry struct {
	hashes  map[string]string // nil: not known (yet)
	noRel   bool              // no published release: not checked
	at      time.Time
	loading bool
}

type exeHashCache struct {
	mu sync.Mutex
	m  map[string]*exeHashEntry
	// fetch is replaced in tests
	fetch func(ctx context.Context, ver string) (map[string]string, error)
}

var releaseVer = regexp.MustCompile(`^\d+\.\d+\.\d+$`)

const exeHashRetry = 30 * time.Minute

// lookup: (official hashes, checkable). Starts a download when needed and
// calls done when it finishes (to re-check the agents).
func (c *exeHashCache) lookup(ver string, done func()) (map[string]string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]*exeHashEntry{}
	}
	e := c.m[ver]
	if e == nil {
		e = &exeHashEntry{}
		c.m[ver] = e
	}
	if e.hashes != nil {
		return e.hashes, true
	}
	if !e.loading && (e.at.IsZero() || time.Since(e.at) > exeHashRetry) {
		e.loading = true
		fetch := c.fetch
		if fetch == nil {
			fetch = updater.OfficialHashes
		}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			h, err := fetch(ctx, ver)
			cancel()
			c.mu.Lock()
			e.loading, e.at = false, time.Now()
			switch {
			case err == nil:
				e.hashes = h
			case errors.Is(err, updater.ErrNoRelease):
				e.noRel = true
			default:
				log.Printf("Проверка файлов агентов %s: не удалось получить контрольные суммы релиза: %v", ver, err)
			}
			c.mu.Unlock()
			if err == nil && done != nil {
				done()
			}
		}()
	}
	return nil, false
}

// analyzeExeHash raises "exehash" when the agent file does not match the
// release. While the answer is unknown (no hash in the report, sums not yet
// downloaded) an existing alert is kept as is.
func (a *App) analyzeExeHash(r *report.Report, prefix string, keep map[string]bool, raise func(kind, sev, t, msg string)) {
	ver := strings.TrimPrefix(r.AgentVersion, "v")
	if !releaseVer.MatchString(ver) || strings.HasPrefix(ver, "0.0.0") {
		return // development build
	}
	if strings.Contains(strings.ToLower(r.OS), "linux") {
		// Linux-агент не сверяется с SHA256SUMS: в релизе его бинарник лежит
		// внутри tar.gz, и хеш исполняемого файла в суммах отсутствует —
		// сверка всегда «не совпала» (1.0.203: ложная критическая тревога
		// «файл агента не совпадает» на Vinchin и других Linux-серверах).
		// Целостность Linux-агента обеспечивают суммы архива при установке и
		// автообновлении.
		return
	}
	h := strings.ToLower(r.ExeSHA256)
	if h == "" {
		keep[prefix+"exehash"] = true
		return
	}
	official, ok := a.exeHashes.lookup(ver, func() { a.recheckExeHashes(ver) })
	if !ok {
		keep[prefix+"exehash"] = true
		return
	}
	// 1.0.193: бренд ZentrixCSL-Agent-…exe; прежние имена NetMonitorAgent-…exe
	// остаются в релизе как копии-алиасы для установленных копий
	if name := official[h]; (strings.HasPrefix(name, "ZentrixCSL-Agent") || strings.HasPrefix(name, "NetMonitorAgent")) &&
		!strings.Contains(name, "Setup") {
		return // файл агента совпадает с релизом (обычный или legacy)
	}
	raise("exehash", "critical", "файл агента не совпадает с официальным релизом",
		"SHA-256 исполняемого файла агента "+ver+" ("+h[:16]+"…) отсутствует в подписанном SHA256SUMS.txt релиза v"+ver+
			". Файл на сервере клиента заменён или изменён — возможно, вредоносной программой. "+
			"Проверьте сервер антивирусом и переустановите агента с официального установщика (Агенты → «Скачать установщик»).")
}

// recheckExeHashes re-analyses the agents of a version once its sums arrive.
func (a *App) recheckExeHashes(ver string) {
	official, ok := a.exeHashes.lookup(ver, func() {})
	if ok {
		// суммы загружены: заодно сверяется файл самой программы
		// («вирус на главном компьютере», selfhash.go)
		a.checkPanelIntegrity(ver, official)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.data.Settings
	for _, rec := range a.agents {
		if rec.Report != nil && rec.Source == "" && strings.TrimPrefix(rec.Report.AgentVersion, "v") == ver && rec.Report.ExeSHA256 != "" {
			a.analyzeLocked(rec, s)
		}
	}
}
