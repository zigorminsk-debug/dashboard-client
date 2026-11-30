package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// LinkState is the result of the last report delivery, written to
// <Dir>/link.json after every attempt so that «NetMonitorAgent.exe status»
// can say why the agent is «не на связи» without reading agent.log (1.0.13).
type LinkState struct {
	Version  string    `json:"version"`
	Started  time.Time `json:"started"`
	LastOK   time.Time `json:"lastOk,omitempty"`
	LastTry  time.Time `json:"lastTry"`
	Failures int       `json:"failures"`
	LastErr  string    `json:"lastErr,omitempty"`
	SentTo   string    `json:"sentTo,omitempty"`
	// EverOK: the last delivery ever, kept across restarts (1.0.17). An agent
	// that has never delivered a report starts with a quick partial report.
	EverOK time.Time `json:"everOk,omitempty"`
	// Hint: the error explained (ExplainSendError) for «status».
	Hint string `json:"hint,omitempty"`
}

func linkPath() string { return filepath.Join(Dir(), "link.json") }

func saveLink(s LinkState) {
	b, _ := json.MarshalIndent(s, "", "  ")
	tmp := linkPath() + ".tmp"
	if os.WriteFile(tmp, b, 0o644) == nil {
		os.Rename(tmp, linkPath())
	}
}

// LoadLink reads the state written by the running service (nil if none).
func LoadLink() *LinkState {
	b, err := os.ReadFile(linkPath())
	if err != nil {
		return nil
	}
	var s LinkState
	if json.Unmarshal(b, &s) != nil {
		return nil
	}
	return &s
}
