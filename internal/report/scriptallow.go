package report

import (
	"strings"
	"time"
)

// ScriptAllow (1.0.128): an exception of the script control — Zentrix CSL
// alerts on every new script execution, except these. Path is matched
// case-insensitively against the full script path: with «*» it is a glob
// (C:\Scripts\*.ps1), without it the exact path. Hash, when set, must be the
// sha256 of the content — a changed file at an allowed path alerts again;
// an execution whose content could not be read is not covered by a strict
// exception (safer to notify).
type ScriptAllow struct {
	ID      string    `json:"id"`
	Path    string    `json:"path"`
	Hash    string    `json:"hash,omitempty"`
	Note    string    `json:"note,omitempty"`
	By      string    `json:"by,omitempty"`
	Created time.Time `json:"created,omitempty"`
}

// Matches: whether the execution of path with the content hash hash (as
// reported by the agent) is covered by the exception.
func (a ScriptAllow) Matches(path, hash string) bool {
	p := normScriptPath(path)
	pat := normScriptPath(a.Path)
	if p == "" || pat == "" {
		return false
	}
	if a.Hash != "" {
		h := strings.TrimSpace(hash)
		if h == "" || !strings.EqualFold(strings.TrimSpace(a.Hash), h) {
			return false
		}
	}
	return scriptGlobMatch(pat, p)
}

// ScriptAllowHit: the first exception covering the execution, its id and
// whether it is covered at all.
func ScriptAllowHit(allow []ScriptAllow, path, hash string) (string, bool) {
	for _, a := range allow {
		if a.Matches(path, hash) {
			return a.ID, true
		}
	}
	return "", false
}

func normScriptPath(s string) string {
	return strings.ToLower(strings.TrimSpace(strings.ReplaceAll(s, "/", `\`)))
}

// scriptGlobMatch: «*» only — a glob over the normalized path; a pattern
// without «*» is the exact path.
func scriptGlobMatch(pat, s string) bool {
	if !strings.Contains(pat, "*") {
		return pat == s
	}
	parts := strings.Split(pat, "*")
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for i := 1; i < len(parts)-1; i++ {
		idx := strings.Index(s, parts[i])
		if idx < 0 {
			return false
		}
		s = s[idx+len(parts[i]):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}
