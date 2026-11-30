package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Extra services the administrator wants to watch on this server (besides
// the built-in catalog: 1C, SQL, licences, Kerio ...). Persisted so that the
// list survives restarts while the server is unreachable.

var (
	svcMu    sync.Mutex
	svcWatch []string
	svcOK    bool
)

func svcPath() string { return filepath.Join(Dir(), "services.json") }

// svcNameRe: Windows service names (no quotes, no control characters).
var svcNameRe = regexp.MustCompile(`^[\pL\pN _.$\-:()@#+]{1,80}$`)

func cleanServiceNames(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, n := range in {
		n = strings.TrimSpace(n)
		if n == "" || !svcNameRe.MatchString(n) || seen[strings.ToLower(n)] {
			continue
		}
		seen[strings.ToLower(n)] = true
		out = append(out, n)
		if len(out) >= 40 {
			break
		}
	}
	return out
}

// SetWatchServices stores the extra services; it reports a change.
func SetWatchServices(names []string) bool {
	names = cleanServiceNames(names)
	svcMu.Lock()
	defer svcMu.Unlock()
	loadWatchServicesLocked()
	changed := strings.Join(names, "\n") != strings.Join(svcWatch, "\n")
	svcWatch, svcOK = names, true
	if changed {
		b, _ := json.Marshal(names)
		os.MkdirAll(Dir(), 0700)
		os.WriteFile(svcPath(), b, 0600)
	}
	return changed
}

func loadWatchServicesLocked() {
	if svcOK {
		return
	}
	svcOK = true
	if b, err := os.ReadFile(svcPath()); err == nil {
		var l []string
		if json.Unmarshal(b, &l) == nil {
			svcWatch = cleanServiceNames(l)
		}
	}
}

func watchServices() []string {
	svcMu.Lock()
	defer svcMu.Unlock()
	loadWatchServicesLocked()
	return append([]string(nil), svcWatch...)
}

// psWatchPrefix declares $NMWatch for the collector script.
func psWatchPrefix(names []string) string {
	q := make([]string, 0, len(names))
	for _, n := range names {
		q = append(q, "'"+strings.ReplaceAll(n, "'", "''")+"'")
	}
	return "$NMWatch = @(" + strings.Join(q, ",") + ")\n"
}

// appKind classifies a business-critical service (see report.AppKind).
func appKind(name string, more ...string) string { return report.AppKind(name, more...) }
