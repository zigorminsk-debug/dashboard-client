//go:build windows

package winapi

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

func readWide(p *uint16, length int) string {
	return syscall.UTF16ToString(unsafe.Slice(p, length+1))
}

func TestLaunchInSessionAPI(t *testing.T) {
	const exe = `C:\Program Files\Zentrix CSL\agent.exe`
	const wantCmd = `"C:\Program Files\Zentrix CSL\agent.exe" help "session with spaces"`
	const desktop = `winsta0\default`
	var closed []syscall.Handle
	api := sessionLaunchAPI{
		queryToken: func(session uint32) (syscall.Token, error) {
			if session != 20 {
				t.Fatalf("session = %d", session)
			}
			return 11, nil
		},
		create: func(token syscall.Token, app, cmd *uint16, si *syscall.StartupInfo, pi *syscall.ProcessInformation) error {
			if token != 11 || readWide(app, len(exe)) != exe || readWide(cmd, len(wantCmd)) != wantCmd {
				t.Fatalf("bad token, application or command line")
			}
			if si.Cb != uint32(unsafe.Sizeof(syscall.StartupInfo{})) || readWide(si.Desktop, len(desktop)) != desktop {
				t.Fatalf("bad startup info")
			}
			pi.Process, pi.Thread = 22, 33
			return nil
		},
		close: func(h syscall.Handle) error { closed = append(closed, h); return nil },
	}
	if err := launchInSession(20, exe, []string{"help", "session with spaces"}, api); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(closed, []syscall.Handle{33, 22, 11}) {
		t.Fatalf("closed %v", closed)
	}

	closed = nil
	api.create = func(_ syscall.Token, _, _ *uint16, _ *syscall.StartupInfo, _ *syscall.ProcessInformation) error {
		return errors.New("access denied")
	}
	if err := launchInSession(20, exe, nil, api); err == nil || !strings.Contains(err.Error(), "access denied") {
		t.Fatalf("create error = %v", err)
	}
	if !reflect.DeepEqual(closed, []syscall.Handle{11}) {
		t.Fatalf("closed after create failure: %v", closed)
	}

	closed = nil
	api.queryToken = func(uint32) (syscall.Token, error) { return 0, errors.New("no token") }
	if err := launchInSession(20, exe, nil, api); err == nil || !strings.Contains(err.Error(), "no token") {
		t.Fatalf("query error = %v", err)
	}
	if len(closed) != 0 {
		t.Fatalf("closed after query failure: %v", closed)
	}
	if err := launchInSession(20, exe, []string{"bad\x00arg"}, api); err == nil || !strings.Contains(err.Error(), "аргументы") {
		t.Fatalf("NUL error = %v", err)
	}
}

// This executes a real Windows process with the same app and mutable command
// line buffers. It does not test CreateProcessAsUser privileges or a second
// session; those require an interactive machine running as LocalSystem.
func TestProcessCommandLineWindows(t *testing.T) {
	if len(os.Args) > 1 && os.Args[len(os.Args)-1] == "netmonitor-child-check" {
		want := []string{"", `with spaces`, `quote"here`, `C:\path with spaces\`, "netmonitor-child-check"}
		if len(os.Args) < len(want) || !reflect.DeepEqual(os.Args[len(os.Args)-len(want):], want) {
			os.Exit(12)
		}
		os.Exit(0)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"-test.run=^TestProcessCommandLineWindows$", "--", "", `with spaces`, `quote"here`, `C:\path with spaces\`, "netmonitor-child-check"}
	app, cmd, err := processCommandLine(exe, args)
	if err != nil {
		t.Fatal(err)
	}
	si := syscall.StartupInfo{Cb: uint32(unsafe.Sizeof(syscall.StartupInfo{}))}
	var pi syscall.ProcessInformation
	if err := syscall.CreateProcess(app, &cmd[0], nil, nil, false, 0, nil, nil, &si, &pi); err != nil {
		t.Fatal(err)
	}
	defer syscall.CloseHandle(pi.Thread)
	defer syscall.CloseHandle(pi.Process)
	state, err := syscall.WaitForSingleObject(pi.Process, 10000)
	if err != nil || state != 0 {
		_ = syscall.TerminateProcess(pi.Process, 1)
		t.Fatalf("child wait: state=%d err=%v", state, err)
	}
	var code uint32
	if err := syscall.GetExitCodeProcess(pi.Process, &code); err != nil || code != 0 {
		t.Fatalf("child exit: code=%d err=%v", code, err)
	}
}
