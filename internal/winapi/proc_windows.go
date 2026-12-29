//go:build windows

package winapi

import (
	"fmt"
	"strings"
	"syscall"
	"unsafe"
)

var procWTSQueryUserToken = &lazyProc{dll: "wtsapi32.dll", name: "WTSQueryUserToken"}
var procProcessIdToSessionId = kernel32.NewProc("ProcessIdToSessionId")

// ProcessIdToSessionId returns the session this process runs in (0 on failure).
func ProcessIdToSessionId(pid uint32) uint32 {
	var sid uint32
	r, _, _ := procProcessIdToSessionId.Call(uintptr(pid), uintptr(unsafe.Pointer(&sid)))
	if r == 0 {
		return 0
	}
	return sid
}

// processCommandLine uses the same escaping rules as os/exec on Windows.
// UTF16FromString also rejects embedded NULs instead of silently dropping them.
func processCommandLine(exe string, args []string) (*uint16, []uint16, error) {
	if exe == "" {
		return nil, nil, fmt.Errorf("пустой путь к исполняемому файлу")
	}
	app, err := syscall.UTF16PtrFromString(exe)
	if err != nil {
		return nil, nil, fmt.Errorf("неверный путь к исполняемому файлу: %w", err)
	}
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, syscall.EscapeArg(exe))
	for _, arg := range args {
		parts = append(parts, syscall.EscapeArg(arg))
	}
	cmd, err := syscall.UTF16FromString(strings.Join(parts, " "))
	if err != nil {
		return nil, nil, fmt.Errorf("неверные аргументы процесса: %w", err)
	}
	return app, cmd, nil
}

// sessionLaunchAPI allows the Windows API boundary and handle ownership to be
// tested without requiring LocalSystem or a real interactive user session.
type sessionLaunchAPI struct {
	queryToken func(uint32) (syscall.Token, error)
	create     func(syscall.Token, *uint16, *uint16, *syscall.StartupInfo, *syscall.ProcessInformation) error
	close      func(syscall.Handle) error
}

func querySessionToken(sessionID uint32) (syscall.Token, error) {
	if err := procWTSQueryUserToken.Find(); err != nil {
		return 0, err
	}
	var token syscall.Token
	r, _, err := procWTSQueryUserToken.Call(uintptr(sessionID), uintptr(unsafe.Pointer(&token)))
	if r == 0 {
		return 0, err
	}
	return token, nil
}

func createSessionProcess(token syscall.Token, app, cmd *uint16, si *syscall.StartupInfo, pi *syscall.ProcessInformation) error {
	const flags = 0x00000200 | 0x00000008 // CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS
	// A nil environment inherits the agent service's environment, not the user's.
	return syscall.CreateProcessAsUser(token, app, cmd, nil, nil, false, flags, nil, nil, si, pi)
}

// LaunchInSession starts the help worker on the interactive desktop of the
// requested session. WTSQueryUserToken returns a primary token and requires a
// LocalSystem caller with SeTcbPrivilege. Failures are reported to the panel.
// A successful CreateProcessAsUser only means the process started; worker
// registration and frames are checked separately by the help manager.
func LaunchInSession(sessionID uint32, exe string, args []string) error {
	return launchInSession(sessionID, exe, args, sessionLaunchAPI{
		queryToken: querySessionToken,
		create:     createSessionProcess,
		close:      syscall.CloseHandle,
	})
}

func launchInSession(sessionID uint32, exe string, args []string, api sessionLaunchAPI) error {
	app, cmd, err := processCommandLine(exe, args)
	if err != nil {
		return err
	}
	token, err := api.queryToken(sessionID)
	if err != nil {
		return fmt.Errorf("не удалось получить токен пользователя сеанса %d (WTSQueryUserToken): %w", sessionID, err)
	}
	defer api.close(syscall.Handle(token))

	desktop, _ := syscall.UTF16PtrFromString(`winsta0\default`)
	si := syscall.StartupInfo{Cb: uint32(unsafe.Sizeof(syscall.StartupInfo{})), Desktop: desktop}
	var pi syscall.ProcessInformation
	// cmd is mutable and points at the first UTF-16 character, not at a pointer.
	if err := api.create(token, app, &cmd[0], &si, &pi); err != nil {
		return fmt.Errorf("CreateProcessAsUser не смог запустить процесс в сеансе %d: %w", sessionID, err)
	}
	api.close(pi.Thread)
	api.close(pi.Process)
	return nil
}
