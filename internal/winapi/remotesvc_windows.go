//go:build windows

package winapi

import (
	"syscall"
	"unsafe"
)

const (
	scManagerConnect       = 0x0001
	scManagerCreateService = 0x0002
	serviceQueryStatus     = 0x0004
	serviceStartRight      = 0x0010
	deleteRight            = 0x10000
	serviceDemandStart     = 3
	serviceErrorIgnore     = 0
)

func scmErr(op string, e error) error {
	if errno, ok := e.(syscall.Errno); ok && errno != 0 {
		return &SCMError{Op: op, Code: uint32(errno)}
	}
	return &SCMError{Op: op, Code: 0}
}

func openRemoteSCM(host string, access uintptr) (uintptr, error) {
	h, _, e := procOpenSCManagerW.Call(uintptr(unsafe.Pointer(u16(`\\`+host))), 0, access)
	if h == 0 {
		return 0, scmErr("OpenSCManager", e)
	}
	return h, nil
}

// RemoteRunOnce runs binPath once on host as LocalSystem through a temporary
// service of its service control manager (RPC over the SMB named pipe
// \pipe\svcctl — works where WMI is closed by the firewall but file sharing
// is open). The service is deleted at once; binPath is not a real service, so
// StartService waits about 30 s and reports 1053 (or 1067) — the normal result:
// the command was started (it must detach the long work, e.g. cmd /c start).
func RemoteRunOnce(host, name, display, binPath string) error {
	scm, err := openRemoteSCM(host, scManagerConnect|scManagerCreateService)
	if err != nil {
		return err
	}
	defer procCloseServiceHandle.Call(scm)
	access := uintptr(serviceStartRight | serviceQueryStatus | deleteRight)
	create := func() (uintptr, error) {
		s, _, e := procCreateServiceW.Call(scm, uintptr(unsafe.Pointer(u16(name))), uintptr(unsafe.Pointer(u16(display))),
			access, serviceWin32OwnProc, serviceDemandStart, serviceErrorIgnore,
			uintptr(unsafe.Pointer(u16(binPath))), 0, 0, 0, 0, 0)
		if s == 0 {
			return 0, e
		}
		return s, nil
	}
	s, e := create()
	if s == 0 {
		if errno, ok := e.(syscall.Errno); ok && errno == 1073 { // ERROR_SERVICE_EXISTS: left from an earlier try
			if old, _, _ := procOpenServiceW.Call(scm, uintptr(unsafe.Pointer(u16(name))), deleteRight); old != 0 {
				procDeleteService.Call(old)
				procCloseServiceHandle.Call(old)
			}
			s, e = create()
		}
		if s == 0 {
			return scmErr("CreateService", e)
		}
	}
	defer procCloseServiceHandle.Call(s)
	defer procDeleteService.Call(s)
	if r, _, e := procStartServiceW.Call(s, 0, 0); r == 0 {
		// ERROR_SERVICE_REQUEST_TIMEOUT; ERROR_PROCESS_ABORTED — cmd ended at once after «start»
		// (the caller checks that the installer really ran)
		if errno, ok := e.(syscall.Errno); ok && (errno == 1053 || errno == 1067) {
			return nil
		}
		return scmErr("StartService", e)
	}
	return nil
}

// RemoteServiceState: "running", "stopped", "pending" or "not installed" of a
// service on host.
func RemoteServiceState(host, name string) (string, error) {
	scm, err := openRemoteSCM(host, scManagerConnect)
	if err != nil {
		return "", err
	}
	defer procCloseServiceHandle.Call(scm)
	s, _, e := procOpenServiceW.Call(scm, uintptr(unsafe.Pointer(u16(name))), serviceQueryStatus)
	if s == 0 {
		if errno, ok := e.(syscall.Errno); ok && errno == 1060 { // ERROR_SERVICE_DOES_NOT_EXIST
			return "not installed", nil
		}
		return "", scmErr("OpenService", e)
	}
	defer procCloseServiceHandle.Call(s)
	var st serviceStatus
	if r, _, e := procQueryServiceStatus.Call(s, uintptr(unsafe.Pointer(&st))); r == 0 {
		return "", scmErr("QueryServiceStatus", e)
	}
	switch st.CurrentState {
	case serviceRunning:
		return "running", nil
	case serviceStopped:
		return "stopped", nil
	}
	return "pending", nil
}
