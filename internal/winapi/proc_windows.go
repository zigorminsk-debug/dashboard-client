//go:build windows

package winapi

// LaunchInSession starts a process in a given Windows session (WTSCreateProcess)
// — used by the remote support worker «NetMonitorAgent.exe help» (1.0.67): the
// agent service runs in session 0, but the screen capture and the input
// injection must happen in the user's interactive session, so the service
// launches the worker there (same idea as the «assist» launcher, but started
// by the service). WTSCreateProcess needs only the session id, not a token.

import (
	"errors"
	"fmt"
	"strings"
	"syscall"
	"unsafe"
)

var procWTSCreateProcessW = wtsapi32.NewProc("WTSCreateProcessW")

var procProcessIdToSessionId = kernel32.NewProc("ProcessIdToSessionId")

// ProcessIdToSessionId returns the session this process runs in (0 on failure).
// The «позвать администратора» launcher reports its session with the staged
// call (assist.go, 1.0.81) — the remote support worker must run where the
// user who called is, not in any first session.
func ProcessIdToSessionId(pid uint32) uint32 {
	var sid uint32
	r, _, _ := procProcessIdToSessionId.Call(uintptr(pid), uintptr(unsafe.Pointer(&sid)))
	if r == 0 {
		return 0
	}
	return sid
}

// startupInfoW mirrors Windows STARTUPINFOW.
type startupInfoW struct {
	Cb                       uint32
	Reserved                 uint32
	Desktop                  *uint16
	Title                    *uint16
	X, Y                     int32
	XSize, YSize             int32
	XCountChars              int32
	YCountChars              int32
	FillAttribute            uint32
	Flags                    uint32
	ShowWindow               uint16
	Reserved2                uint16
	Reserved3                [6]byte
	StdInput, StdOut, StdErr uintptr
}

// processInfo mirrors Windows PROCESS_INFORMATION.
type processInfo struct {
	ProcessHandle uintptr
	ThreadHandle  uintptr
	ProcessID     uint32
	ThreadID      uint32
}

// quoteArg quotes a command-line argument when it contains a space.
func quoteArg(s string) string {
	if s == "" || !strings.ContainsAny(s, " \t") {
		return s
	}
	return `"` + s + `"`
}

// LaunchInSession runs exe with args in the given session. The process is
// detached and not waited for.
func LaunchInSession(sessionID uint32, exe string, args []string) error {
	if err := procWTSCreateProcessW.Find(); err != nil {
		return fmt.Errorf("WTSCreateProcessW недоступна в этой системе: %w", err)
	}
	if wtsapi32.Load() != nil {
		return errors.New("wtsapi32.dll недоступна")
	}
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, quoteArg(exe))
	for _, a := range args {
		parts = append(parts, quoteArg(a))
	}
	cmdline := strings.Join(parts, " ")

	exePtr, _ := syscall.UTF16PtrFromString(exe)
	cmdPtr, _ := syscall.UTF16PtrFromString(cmdline)

	var si startupInfoW
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi processInfo

	r, _, callErr := procWTSCreateProcessW.Call(
		0,                                // hWndServer = NULL (local)
		uintptr(sessionID),               // dwSessionId
		uintptr(unsafe.Pointer(exePtr)),  // lpApplicationName
		uintptr(unsafe.Pointer(&cmdPtr)), // lpCommandLine
		0, 0,                             // lpProcessAttributes, lpThreadAttributes
		0x00000200|0x00000008,        // CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS
		0,                            // lpEnvironment
		0,                            // lpCurrentDirectory
		uintptr(unsafe.Pointer(&si)), // lpStartupInfo
		uintptr(unsafe.Pointer(&pi)), // lpProcessInformation
	)
	if r == 0 {
		return fmt.Errorf("WTSCreateProcess не смог запустить процесс в сеансе %d: %v", sessionID, callErr)
	}
	syscall.CloseHandle(syscall.Handle(pi.ThreadHandle))
	syscall.CloseHandle(syscall.Handle(pi.ProcessHandle))
	return nil
}
