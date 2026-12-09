package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// RustDesk corporate deployment (1.0.90+): after a silent install the config
// of the client points at the company's server — the address and the key the
// administrator entered in NetMonitor (Настройки → «Подключение агентов»).
// The same merge runs in the installer (installer/agent.iss [Code]).

// rustdeskManagedKeys: the keys this code owns in RustDesk.toml; everything
// else in the file (id, options…) is kept as is.
var rustdeskManagedKeys = map[string]bool{
	"custom-rendezvous-server": true,
	"relay-server":             true,
	"key":                      true,
}

// mergeRustDeskConfig writes/updates the managed keys of RustDesk.toml
// (single-quoted TOML literals), keeping the rest of the file. Empty server
// and key — nothing to do. Returns an error only for real I/O failures.
func mergeRustDeskConfig(path, server, key string) error {
	server = strings.ReplaceAll(strings.TrimSpace(server), "'", "")
	key = strings.ReplaceAll(strings.TrimSpace(key), "'", "")
	if server == "" && key == "" {
		return nil
	}
	var keep []string
	if b, err := os.ReadFile(path); err == nil {
		for _, ln := range strings.Split(string(b), "\n") {
			t := strings.TrimSpace(ln)
			if i := strings.Index(t, "="); i > 0 {
				if rustdeskManagedKeys[strings.TrimSpace(t[:i])] {
					continue // replaced below
				}
			}
			keep = append(keep, ln)
		}
	}
	for len(keep) > 0 && strings.TrimSpace(keep[len(keep)-1]) == "" {
		keep = keep[:len(keep)-1]
	}
	var out strings.Builder
	for _, ln := range keep {
		out.WriteString(ln)
		out.WriteString("\n")
	}
	if server != "" {
		fmt.Fprintf(&out, "custom-rendezvous-server = '%s'\n", server)
		fmt.Fprintf(&out, "relay-server = '%s'\n", server)
	}
	if key != "" {
		fmt.Fprintf(&out, "key = '%s'\n", key)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(out.String()), 0o644)
}
