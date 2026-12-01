//go:build windows

package winapi

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Runs on the Windows CI (an administrator): the real ACL calls.
func TestLockDirTree(t *testing.T) {
	if !IsAdmin() {
		t.Skip("needs administrator rights")
	}
	dir := filepath.Join(t.TempDir(), "agentdata")
	os.MkdirAll(dir, 0o700)
	f := filepath.Join(dir, "config.json")
	os.WriteFile(f, []byte("{}"), 0o600)
	before, err := FileSDDL(dir)
	if err != nil {
		t.Fatal(err)
	}
	if SDDLLocked(before) {
		t.Fatalf("a new folder in TEMP must inherit permissions: %s", before)
	}
	if err := LockDir(dir); err != nil {
		t.Fatal("LockDir:", err)
	}
	if err := LockDirTree(dir); err != nil {
		t.Fatal("LockDirTree:", err)
	}
	after, _ := FileSDDL(dir)
	if !SDDLLocked(after) || SDDLOwner(after) != "BA" {
		t.Fatalf("folder after lock: %s", after)
	}
	child, _ := FileSDDL(f)
	if SDDLOwner(child) != "BA" || strings.Contains(child, ";;;BU)") || strings.Contains(child, ";;;AU)") {
		t.Fatalf("file after lock: %s", child)
	}
	if b, err := os.ReadFile(f); err != nil || string(b) != "{}" {
		t.Fatal("an administrator must still read the file:", err)
	}
}

func TestIsLocalAdminAndReparse(t *testing.T) {
	tok, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid, _ := u.User.Sid.String()
	admin, known := IsLocalAdmin(sid)
	t.Logf("current user %s (%s): admin=%v known=%v", sid, AccountName(sid), admin, known)
	if known && IsAdmin() && !admin {
		t.Fatal("the administrator running the tests is not recognised as one")
	}
	if a, k := IsLocalAdmin("S-1-5-32-544"); !a || !k {
		t.Fatal("Administrators group")
	}
	dir := t.TempDir()
	target, link := filepath.Join(dir, "target"), filepath.Join(dir, "link")
	os.Mkdir(target, 0o700)
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("mklink: %v %s", err, out)
	}
	if !IsReparsePoint(link) || IsReparsePoint(target) {
		t.Fatal("IsReparsePoint")
	}
}
