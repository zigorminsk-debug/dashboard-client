//go:build windows

package winapi

import (
	"errors"
	"fmt"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	procOpenSCManagerW               = advapi32.NewProc("OpenSCManagerW")
	procCreateServiceW               = advapi32.NewProc("CreateServiceW")
	procOpenServiceW                 = advapi32.NewProc("OpenServiceW")
	procStartServiceW                = advapi32.NewProc("StartServiceW")
	procControlService               = advapi32.NewProc("ControlService")
	procDeleteService                = advapi32.NewProc("DeleteService")
	procCloseServiceHandle           = advapi32.NewProc("CloseServiceHandle")
	procQueryServiceStatus           = advapi32.NewProc("QueryServiceStatus")
	procChangeServiceConfig2W        = advapi32.NewProc("ChangeServiceConfig2W")
	procStartServiceCtrlDispatcherW  = advapi32.NewProc("StartServiceCtrlDispatcherW")
	procRegisterServiceCtrlHandlerEx = advapi32.NewProc("RegisterServiceCtrlHandlerExW")
	procSetServiceStatus             = advapi32.NewProc("SetServiceStatus")
)

const (
	scManagerAllAccess  = 0xF003F
	serviceAllAccess    = 0xF01FF
	serviceWin32OwnProc = 0x10
	serviceAutoStart    = 0x2
	serviceErrorNormal  = 0x1

	serviceStopped      = 1
	serviceStartPending = 2
	serviceStopPending  = 3
	serviceRunning      = 4

	serviceControlStop        = 1
	serviceControlInterrogate = 4
	serviceControlShutdown    = 5
	serviceAcceptStop         = 1
	serviceAcceptShutdown     = 4

	serviceConfigDescription    = 1
	serviceConfigFailureActions = 2
)

type serviceStatus struct {
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
}

type scAction struct {
	Type  uint32
	Delay uint32
}

type serviceFailureActions struct {
	ResetPeriod uint32
	RebootMsg   *uint16
	Command     *uint16
	ActionsLen  uint32
	Actions     *scAction
}

func openSCM() (uintptr, error) {
	h, _, err := procOpenSCManagerW.Call(0, 0, scManagerAllAccess)
	if h == 0 {
		return 0, fmt.Errorf("нет доступа к диспетчеру служб (нужны права администратора): %v", err)
	}
	return h, nil
}

// InstallService registers an auto-start service running as LocalSystem
// that is restarted automatically on failure.
func InstallService(name, display, description, binPath string) error {
	scm, err := openSCM()
	if err != nil {
		return err
	}
	defer procCloseServiceHandle.Call(scm)
	s, _, e := procCreateServiceW.Call(scm, uintptr(unsafe.Pointer(u16(name))), uintptr(unsafe.Pointer(u16(display))),
		serviceAllAccess, serviceWin32OwnProc, serviceAutoStart, serviceErrorNormal,
		uintptr(unsafe.Pointer(u16(binPath))), 0, 0, 0, 0, 0)
	if s == 0 {
		if errno, ok := e.(syscall.Errno); ok && errno == 1073 { // ERROR_SERVICE_EXISTS
			s, _, e = procOpenServiceW.Call(scm, uintptr(unsafe.Pointer(u16(name))), serviceAllAccess)
			if s == 0 {
				return fmt.Errorf("OpenService: %v", e)
			}
		} else {
			return fmt.Errorf("CreateService: %v", e)
		}
	}
	defer procCloseServiceHandle.Call(s)
	desc := struct{ D *uint16 }{u16(description)}
	procChangeServiceConfig2W.Call(s, serviceConfigDescription, uintptr(unsafe.Pointer(&desc)))
	actions := []scAction{{1, 5000}, {1, 10000}, {1, 30000}} // SC_ACTION_RESTART
	fa := serviceFailureActions{ResetPeriod: 86400, ActionsLen: uint32(len(actions)), Actions: &actions[0]}
	procChangeServiceConfig2W.Call(s, serviceConfigFailureActions, uintptr(unsafe.Pointer(&fa)))
	return nil
}

func withService(name string, fn func(s uintptr) error) error {
	scm, err := openSCM()
	if err != nil {
		return err
	}
	defer procCloseServiceHandle.Call(scm)
	s, _, e := procOpenServiceW.Call(scm, uintptr(unsafe.Pointer(u16(name))), serviceAllAccess)
	if s == 0 {
		return fmt.Errorf("служба %s не найдена: %v", name, e)
	}
	defer procCloseServiceHandle.Call(s)
	return fn(s)
}

// StartService starts an installed service.
func StartService(name string) error {
	return withService(name, func(s uintptr) error {
		r, _, e := procStartServiceW.Call(s, 0, 0)
		if r == 0 {
			if errno, ok := e.(syscall.Errno); ok && errno == 1056 { // already running
				return nil
			}
			return fmt.Errorf("StartService: %v", e)
		}
		return nil
	})
}

// StopService stops a service and waits up to 20 s for it to stop.
func StopService(name string) error {
	return withService(name, func(s uintptr) error {
		var st serviceStatus
		procControlService.Call(s, serviceControlStop, uintptr(unsafe.Pointer(&st)))
		for i := 0; i < 40; i++ {
			procQueryServiceStatus.Call(s, uintptr(unsafe.Pointer(&st)))
			if st.CurrentState == serviceStopped {
				return nil
			}
			time.Sleep(500 * time.Millisecond)
		}
		return errors.New("служба не остановилась за 20 секунд")
	})
}

// ServiceState returns "running", "stopped", "pending" or "not installed".
func ServiceState(name string) string {
	state := "not installed"
	withService(name, func(s uintptr) error {
		var st serviceStatus
		procQueryServiceStatus.Call(s, uintptr(unsafe.Pointer(&st)))
		switch st.CurrentState {
		case serviceRunning:
			state = "running"
		case serviceStopped:
			state = "stopped"
		default:
			state = "pending"
		}
		return nil
	})
	return state
}

// RemoveService stops and deletes a service.
func RemoveService(name string) error {
	StopService(name)
	return withService(name, func(s uintptr) error {
		r, _, e := procDeleteService.Call(s)
		if r == 0 {
			return fmt.Errorf("DeleteService: %v", e)
		}
		return nil
	})
}

// ---------------------------------------------------------------- running as a service

type svcRunner struct {
	name   string
	run    func(stop <-chan struct{})
	handle uintptr
	stop   chan struct{}
	once   sync.Once
	status serviceStatus
	mu     sync.Mutex
}

var runner *svcRunner

func (r *svcRunner) setState(state uint32, exitCode uint32) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.status.ServiceType = serviceWin32OwnProc
	r.status.CurrentState = state
	r.status.Win32ExitCode = exitCode
	if state == serviceRunning {
		r.status.ControlsAccepted = serviceAcceptStop | serviceAcceptShutdown
	} else {
		r.status.ControlsAccepted = 0
	}
	if state == serviceStartPending || state == serviceStopPending {
		r.status.CheckPoint++
		r.status.WaitHint = 10000
	} else {
		r.status.CheckPoint = 0
		r.status.WaitHint = 0
	}
	procSetServiceStatus.Call(r.handle, uintptr(unsafe.Pointer(&r.status)))
}

func svcCtrlHandler(ctrl, evType, evData, ctx uintptr) uintptr {
	switch uint32(ctrl) {
	case serviceControlStop, serviceControlShutdown:
		runner.setState(serviceStopPending, 0)
		runner.once.Do(func() { close(runner.stop) })
	case serviceControlInterrogate:
		runner.mu.Lock()
		procSetServiceStatus.Call(runner.handle, uintptr(unsafe.Pointer(&runner.status)))
		runner.mu.Unlock()
	}
	return 0
}

func svcMain(argc uint32, argv **uint16) uintptr {
	h, _, _ := procRegisterServiceCtrlHandlerEx.Call(uintptr(unsafe.Pointer(u16(runner.name))), syscall.NewCallback(svcCtrlHandler), 0)
	runner.handle = h
	runner.setState(serviceStartPending, 0)
	runner.setState(serviceRunning, 0)
	runner.run(runner.stop)
	runner.setState(serviceStopped, 0)
	return 0
}

// RunService connects to the service control manager and executes run
// until the service is stopped. It blocks.
func RunService(name string, run func(stop <-chan struct{})) error {
	runner = &svcRunner{name: name, run: run, stop: make(chan struct{})}
	table := []struct {
		name *uint16
		proc uintptr
	}{{u16(name), syscall.NewCallback(svcMain)}, {nil, 0}}
	r, _, e := procStartServiceCtrlDispatcherW.Call(uintptr(unsafe.Pointer(&table[0])))
	if r == 0 {
		return fmt.Errorf("StartServiceCtrlDispatcher: %v", e)
	}
	return nil
}
