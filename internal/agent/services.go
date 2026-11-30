package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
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

// appKind classifies a business-critical service by its name, executable
// path and display name.
func appKind(name string, more ...string) string {
	n := strings.ToUpper(name)
	path, display := "", ""
	if len(more) > 0 {
		path = strings.ToLower(more[0])
	}
	if len(more) > 1 {
		display = strings.ToLower(more[1])
	}
	all := strings.ToLower(name) + " " + display + " " + path
	is1C := strings.Contains(all, "1c") || strings.Contains(all, "1с") // latin / cyrillic
	switch {
	case n == "MSSQLSERVER" || strings.HasPrefix(n, "MSSQL$"):
		return "mssql"
	case n == "SQLSERVERAGENT" || strings.HasPrefix(n, "SQLAGENT"):
		return "mssql-agent"
	case strings.HasPrefix(n, "POSTGRESQL"):
		return "postgres"
	case strings.HasPrefix(n, "MSSQL"):
		return "mssql"
	case strings.Contains(path, `\ras.exe`):
		return "1c-ras"
	case strings.Contains(path, "crserver.exe"):
		return "1c-crserver"
	case strings.Contains(path, "ragent.exe"):
		return "1c"
	case strings.Contains(path, "hasplms") || n == "HASPLMS":
		return "hasp"
	case is1C && (strings.Contains(all, "licen") || strings.Contains(all, "лиценз")):
		return "1c-license"
	case strings.Contains(all, "kerio") && (strings.Contains(all, "vpn")):
		return "kerio-vpn"
	case strings.Contains(all, "kerio") && (strings.Contains(all, "connect") || strings.Contains(all, "mail")):
		return "kerio-connect"
	case strings.Contains(all, "kerio"):
		return "kerio"
	case n == "W3SVC":
		return "iis"
	case strings.HasPrefix(n, "APACHE"):
		return "apache"
	case n == "TERMSERVLICENSING":
		return "rds-license"
	case n == "TSGATEWAY":
		return "rdgateway"
	case n == "NTDS":
		return "ad"
	case n == "DNS":
		return "dns"
	case n == "DHCPSERVER":
		return "dhcp"
	case strings.HasPrefix(n, "1C:ENTERPRISE") || strings.HasPrefix(n, "1C:ПРЕДПРИЯТИЕ"):
		return "1c"
	}
	return "custom"
}
