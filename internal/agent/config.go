// Package agent implements Zentrix CSL Agent which runs on client servers
// as a Windows service and reports system health to the administrator.
package agent

import (
	"encoding/json"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// ServiceName is the Windows service name of the agent.
const ServiceName = "NetMonitorAgent"

// Config is stored in %ProgramData%\NetMonitorAgent\config.json.
type Config struct {
	Server      string `json:"server"`      // https://admin-host:8766
	Key         string `json:"key"`         // client or global agent key
	Fingerprint string `json:"fingerprint"` // pinned SHA-256 of the admin TLS certificate
	Interval    int    `json:"interval"`    // seconds between reports
	HeavyMin    int    `json:"heavyMinutes"`
	Name        string `json:"name"` // optional display name instead of the hostname
	AutoUpdate  bool   `json:"autoUpdate"`
	UpdateHours int    `json:"updateHours"`
	// AllowCommands permits remote maintenance commands from the
	// administrator (restart a service, clean temp, reboot ...). Commands
	// are accepted only over TLS with a pinned certificate.
	AllowCommands bool `json:"allowCommands"`
	// Failover is the ordered list of standby servers (administrator
	// workstations) given by the main server; used when it does not answer.
	Failover []string `json:"failover,omitempty"`
	// InitChecks: «Что мониторить» chosen in the installer (--checks-off,
	// --svc-off), sent with every report; the server applies it once.
	InitChecks *report.InitChecks `json:"initChecks,omitempty"`
	// RelayPort: this agent is the main agent of the network and accepts the
	// reports of other agents on this LAN port (relay.go); 0 — it is not.
	// Set by the administrator in Zentrix CSL (Reply.RelaySet).
	RelayPort int `json:"relayPort,omitempty"`
	// RelayKeys: the keys (report.RelayKeyHash) Zentrix CSL accepts from the
	// agents behind this main agent besides its own key — the client's key
	// and the common key (Reply.RelayKeys, 1.0.295). Kept here: the config
	// is reloaded before every report.
	RelayKeys []string `json:"relayKeys,omitempty"`

	dryRun bool // «check»: do not save the trusted fingerprint
}

// DryRun: the config is used for a one-off check and must not be saved.
func (c *Config) DryRun() { c.dryRun = true }

// Dir returns the agent data directory.
func Dir() string {
	if d := os.Getenv("NM_AGENT_DIR"); d != "" {
		return d
	}
	if runtime.GOOS == "windows" {
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return filepath.Join(pd, "NetMonitorAgent")
	}
	// Linux-служба (1.0.192): /var/lib/netmonitor-agent; без root — в домашней
	// папке (для отладки `run` под обычным пользователем)
	return linuxDir()
}

var (
	linuxDirOnce sync.Once
	linuxDirVal  string
)

func linuxDir() string {
	linuxDirOnce.Do(func() {
		for _, d := range []string{"/var/lib/netmonitor-agent",
			filepath.Join(os.Getenv("HOME"), ".local", "share", "netmonitor-agent")} {
			if d == filepath.Join(os.Getenv("HOME"), ".local", "share", "netmonitor-agent") && os.Getenv("HOME") == "" {
				continue
			}
			if err := os.MkdirAll(d, 0o700); err == nil {
				linuxDirVal = d
				return
			}
		}
		linuxDirVal = filepath.Join(os.TempDir(), "NetMonitorAgent")
	})
	return linuxDirVal
}

func configPath() string { return filepath.Join(Dir(), "config.json") }

// LoadConfig reads the configuration (defaults when missing).
func LoadConfig() (*Config, error) {
	c := &Config{Interval: 60, HeavyMin: 5, AutoUpdate: true, UpdateHours: 6, AllowCommands: true}
	b, err := os.ReadFile(configPath())
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if err == nil {
		if err := json.Unmarshal(b, c); err != nil {
			return nil, err
		}
	}
	if c.Interval < 10 {
		c.Interval = 60
	}
	if c.HeavyMin < 1 {
		c.HeavyMin = 5
	}
	if c.UpdateHours < 1 {
		c.UpdateHours = 6
	}
	return c, nil
}

// Save writes the configuration.
func (c *Config) Save() error {
	if err := os.MkdirAll(Dir(), 0700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	tmp := configPath() + ".tmp"
	if err := writeNew(tmp, b); err != nil {
		return err
	}
	return os.Rename(tmp, configPath())
}

// SetupLog directs log output to agent.log (and stderr when interactive).
func SetupLog(interactive bool) {
	os.MkdirAll(Dir(), 0700)
	path := filepath.Join(Dir(), "agent.log")
	if st, err := os.Stat(path); err == nil && st.Size() > 2*1024*1024 {
		os.Remove(path + ".1")
		os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	if interactive {
		log.SetOutput(io.MultiWriter(os.Stderr, f))
	} else {
		log.SetOutput(f)
	}
}
