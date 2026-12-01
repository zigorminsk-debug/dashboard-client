package agent

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

// fakeACL simulates the Windows permissions of the agent folder.
type fakeACL struct {
	locked  bool
	owners  map[string]string // file name → owner SID
	links   map[string]bool
	admins  map[string]bool
	treeErr error
	calls   []string
}

func (f *fakeACL) ops() aclOps {
	return aclOps{
		supported: true,
		sddl: func(p string) (string, error) {
			if filepath.Base(p) == filepath.Base(Dir()) {
				if f.locked {
					return winapi.LockDirSDDL, nil
				}
				return "O:SYD:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;0x1200a9;;;BU)(A;CIID;DCLCRPCR;;;BU)", nil
			}
			o := f.owners[filepath.Base(p)]
			if o == "" {
				o = "SY"
			}
			return "O:" + o + "D:AI(A;ID;FA;;;SY)", nil
		},
		lockDir:  func(string) error { f.calls = append(f.calls, "lockDir"); f.locked = true; return nil },
		lockTree: func(string) error { f.calls = append(f.calls, "lockTree"); return f.treeErr },
		reparse:  func(p string) bool { return f.links[filepath.Base(p)] },
		isAdmin: func(sid string) (bool, bool) {
			a, ok := f.admins[sid]
			return a, ok
		},
		account: func(sid string) string { return `SRV\` + sid[len(sid)-4:] },
	}
}

func withACL(t *testing.T, f *fakeACL) {
	t.Helper()
	old := acl
	acl = f.ops()
	t.Setenv("NM_AGENT_DIR", filepath.Join(t.TempDir(), "NetMonitorAgent"))
	t.Cleanup(func() { acl = old; ddState = nil })
}

func TestSecureDataDir(t *testing.T) {
	const user, admin = "S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002"
	f := &fakeACL{owners: map[string]string{"config.json.tmp": user, "config.json": admin, "watch.json": "S-1-5-21-9-9-9-7777"},
		links: map[string]bool{"tasks.json": true}, admins: map[string]bool{user: false, admin: true}}
	withACL(t, f)
	dir := Dir()
	os.MkdirAll(filepath.Join(dir, "planted"), 0o700)
	for _, n := range []string{"config.json", "config.json.tmp", "watch.json", "tasks.json", "agent.log"} {
		os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600)
	}
	st := SecureDataDir()
	if st == nil || st.Err != "" || strings.Join(f.calls, ",") != "lockDir,lockTree" {
		t.Fatalf("state %+v calls %v", st, f.calls)
	}
	exists := func(n string) bool { _, err := os.Lstat(filepath.Join(dir, n)); return err == nil }
	if exists("config.json.tmp") || !exists("config.json.tmp.foreign-"+st.Fixed.Format("20060102-150405")) {
		t.Fatal("a file planted by an ordinary user must be renamed")
	}
	if !exists("config.json") || !exists("watch.json") || !exists("agent.log") {
		t.Fatal("files of administrators, SYSTEM and unknown owners are kept")
	}
	if exists("tasks.json") || exists("planted") {
		t.Fatal("links and sub-folders must be removed")
	}
	if len(st.Foreign) != 3 || !strings.Contains(strings.Join(st.Foreign, "\n"), `SRV\1001`) {
		t.Fatalf("findings: %q", st.Foreign)
	}
	if r := dataDirReport(time.Now()); r == nil || len(r.Foreign) != 3 {
		t.Fatal("findings go to the reports")
	}
	if dataDirReport(time.Now().Add(8*24*time.Hour)) != nil {
		t.Fatal("…for 7 days")
	}
	// next start: the folder is protected — nothing is done, findings of the
	// earlier start are still reported (they survive a restart)
	f.calls = nil
	ddState = nil
	if SecureDataDir() != nil || len(f.calls) != 0 {
		t.Fatalf("protected folder: %v", f.calls)
	}
	if r := dataDirReport(time.Now()); r == nil || len(r.Foreign) != 3 {
		t.Fatal("findings must survive a restart")
	}
}

func TestSecureDataDirErrors(t *testing.T) {
	f := &fakeACL{treeErr: errors.New("access denied")}
	withACL(t, f)
	st := SecureDataDir()
	if st == nil || !strings.Contains(st.Err, "access denied") || dataDirReport(time.Now()) == nil {
		t.Fatalf("an error must be reported: %+v", st)
	}
	// no Windows ACLs (Linux tests, other OS): nothing happens
	acl.supported = false
	if SecureDataDir() != nil {
		t.Fatal("unsupported")
	}
}

// A file prepared by another user is replaced, not reused with its permissions.
func TestWriteNew(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json.tmp")
	os.WriteFile(p, []byte("planted by a user"), 0o666)
	if err := writeNew(p, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	st, _ := os.Stat(p)
	if string(b) != "{}" || (st.Mode().Perm()&0o077 != 0 && os.Getenv("OS") != "Windows_NT") {
		t.Fatalf("%q %v", b, st.Mode())
	}
}
