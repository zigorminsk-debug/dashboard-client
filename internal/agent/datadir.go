package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

// Protection of the agent folder C:\ProgramData\NetMonitorAgent (security
// audit A-12). The folder inherited «Users: read, create files» from
// C:\ProgramData: any user of a client server could read the client key in
// config.json and plant files the agent (SYSTEM) trusts — for example
// config.json.tmp, which then became config.json owned by that user. Now the
// agent, on every start of the service and on install/config:
//
//  1. closes the folder (SYSTEM and Administrators only, no inheritance);
//  2. removes links and sub-folders (the agent creates none) and renames
//     files created by ordinary users to *.foreign-<time>;
//  3. resets owner and permissions of everything inside.
//
// Findings go to the agent log and, for 7 days, to the reports: Zentrix CSL
// raises the alert «в папке агента были чужие файлы».

// aclOps: the Windows calls (replaced in tests).
type aclOps struct {
	supported bool
	sddl      func(string) (string, error)
	lockDir   func(string) error
	lockTree  func(string) error
	reparse   func(string) bool
	isAdmin   func(sid string) (admin, known bool)
	account   func(sid string) string
}

var acl = aclOps{winapi.Supported, winapi.FileSDDL, winapi.LockDir, winapi.LockDirTree, winapi.IsReparsePoint, winapi.IsLocalAdmin, winapi.AccountName}

const dataDirKeep = 7 * 24 * time.Hour

var (
	ddMu    sync.Mutex
	ddState *report.DataDirState
)

func dataDirStatePath() string { return filepath.Join(Dir(), "datadir.json") }

// SecureDataDir protects the agent folder; returns what was done (nil: the
// folder was already protected and nothing is pending).
func SecureDataDir() *report.DataDirState {
	if !acl.supported {
		return nil
	}
	dir := Dir()
	os.MkdirAll(dir, 0o700)
	now := time.Now()
	st := secureDir(dir, now)
	ddMu.Lock()
	defer ddMu.Unlock()
	if st == nil {
		// already protected: findings of an earlier start are still reported
		if b, err := os.ReadFile(dataDirStatePath()); err == nil {
			var old report.DataDirState
			if json.Unmarshal(b, &old) == nil && now.Sub(old.Fixed) < dataDirKeep {
				ddState = &old
			}
		}
		return nil
	}
	ddState = st
	if b, err := json.Marshal(st); err == nil {
		writeNew(dataDirStatePath(), b)
	}
	return st
}

func secureDir(dir string, now time.Time) *report.DataDirState {
	sd, err := acl.sddl(dir)
	if err != nil {
		return &report.DataDirState{Fixed: now, Err: "не удалось прочитать права папки " + dir + ": " + err.Error()}
	}
	if winapi.SDDLLocked(sd) && winapi.TrustedOwner(winapi.SDDLOwner(sd)) {
		return nil
	}
	st := &report.DataDirState{Fixed: now}
	// first close the folder: nobody can add anything while it is cleaned
	if err := acl.lockDir(dir); err != nil {
		st.Err = "не удалось закрыть папку " + dir + " (нужны права SYSTEM или администратора): " + err.Error()
		return st
	}
	entries, _ := os.ReadDir(dir)
	stamp := now.Format("20060102-150405")
	for _, e := range entries {
		name := e.Name()
		p := filepath.Join(dir, name)
		switch {
		case acl.reparse(p):
			// a link / junction: removing it removes the link, not its target
			if err := os.Remove(p); err == nil {
				st.Foreign = append(st.Foreign, name+" — ссылка, удалена")
			}
		case e.IsDir():
			if err := os.RemoveAll(p); err == nil {
				st.Foreign = append(st.Foreign, name+`\ — папка, удалена`)
			}
		default:
			fs, err := acl.sddl(p)
			if err != nil {
				continue
			}
			owner := winapi.SDDLOwner(fs)
			if winapi.TrustedOwner(owner) {
				continue
			}
			if admin, known := acl.isAdmin(owner); !known || admin {
				continue // created by an administrator (or cannot tell): kept
			}
			who := acl.account(owner)
			if who == "" {
				who = owner
			}
			if strings.Contains(name, ".foreign-") {
				os.Remove(p) // a renamed file from an earlier start that came back
				continue
			}
			nn := name + ".foreign-" + stamp
			if os.Rename(p, filepath.Join(dir, nn)) == nil {
				st.Foreign = append(st.Foreign, name+" — создан пользователем "+who+", переименован в "+nn)
			}
		}
	}
	if err := acl.lockTree(dir); err != nil {
		st.Err = "не удалось сбросить права файлов в " + dir + ": " + err.Error()
	}
	return st
}

// LogDataDir writes what SecureDataDir did to the agent log.
func LogDataDir(st *report.DataDirState) {
	if st == nil {
		return
	}
	if st.Err != "" {
		log.Printf("Защита папки агента: %s", st.Err)
	}
	if st.Err == "" {
		log.Printf("Права на папку %s исправлены: доступ только у SYSTEM и администраторов (раньше файлы могли читать и создавать обычные пользователи)", Dir())
	}
	for _, f := range st.Foreign {
		log.Printf("ВНИМАНИЕ: в папке агента найден чужой объект: %s", f)
	}
}

// dataDirReport: what goes into reports (findings and errors, 7 days).
func dataDirReport(now time.Time) *report.DataDirState {
	ddMu.Lock()
	defer ddMu.Unlock()
	if ddState == nil || (len(ddState.Foreign) == 0 && ddState.Err == "") || now.Sub(ddState.Fixed) >= dataDirKeep {
		return nil
	}
	c := *ddState
	c.Foreign = append([]string(nil), ddState.Foreign...)
	return &c
}

// writeNew writes a file that nobody else may have prepared: an existing
// file (possibly created by another user with its own permissions) is
// removed first and the new one is created exclusively.
func writeNew(path string, b []byte) error {
	os.Remove(path)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

var (
	selfHashOnce sync.Once
	selfHashVal  string
)

// selfHash: SHA-256 of the running executable ("" until computed).
func selfHash() string {
	selfHashOnce.Do(func() {
		exe, err := os.Executable()
		if err != nil {
			return
		}
		f, err := os.Open(exe)
		if err != nil {
			return
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err == nil {
			selfHashVal = hex.EncodeToString(h.Sum(nil))
		}
	})
	return selfHashVal
}
