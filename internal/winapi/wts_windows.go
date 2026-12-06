//go:build windows

package winapi

import (
	"syscall"
	"unsafe"
)

var (
	wtsapi32                        = syscall.NewLazyDLL("wtsapi32.dll")
	procWTSEnumerateSessionsW       = wtsapi32.NewProc("WTSEnumerateSessionsW")
	procWTSQuerySessionInformationW = wtsapi32.NewProc("WTSQuerySessionInformationW")
	procWTSFreeMemory               = wtsapi32.NewProc("WTSFreeMemory")
)

const (
	wtsUserName    = 5
	wtsDomainName  = 7
	wtsClientName  = 10
	wtsSessionInfo = 24
)

type wtsSessionInfoW struct {
	SessionID      uint32
	WinStationName *uint16
	State          uint32
}

func wtsQuery(id uint32, class uintptr) ([]byte, bool) {
	var buf *byte
	var n uint32
	r, _, _ := procWTSQuerySessionInformationW.Call(0, uintptr(id), class, uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n)))
	if r == 0 || buf == nil {
		return nil, false
	}
	defer procWTSFreeMemory.Call(uintptr(unsafe.Pointer(buf)))
	if n == 0 || n > 1<<16 {
		return nil, false
	}
	return append([]byte(nil), unsafe.Slice(buf, n)...), true
}

func wtsString(id uint32, class uintptr) string {
	b, ok := wtsQuery(id, class)
	if !ok || len(b) < 2 {
		return ""
	}
	u := unsafe.Slice((*uint16)(unsafe.Pointer(&b[0])), len(b)/2)
	return syscall.UTF16ToString(u)
}

// Sessions: the users logged on to this computer (console and RDP);
// ok=false when Windows could not list the sessions.
func Sessions() ([]Session, bool) {
	if wtsapi32.Load() != nil {
		return nil, false
	}
	var p *wtsSessionInfoW
	var count uint32
	r, _, _ := procWTSEnumerateSessionsW.Call(0, 0, 1, uintptr(unsafe.Pointer(&p)), uintptr(unsafe.Pointer(&count)))
	if r == 0 || p == nil {
		return nil, false
	}
	defer procWTSFreeMemory.Call(uintptr(unsafe.Pointer(p)))
	list := unsafe.Slice(p, count)
	var out []Session
	for _, si := range list {
		user := wtsString(si.SessionID, wtsUserName)
		if user == "" {
			continue // services, listeners
		}
		s := Session{ID: si.SessionID, State: wtsState(si.State), User: user}
		if d := wtsString(si.SessionID, wtsDomainName); d != "" {
			s.User = d + "\\" + user
		}
		if si.WinStationName != nil {
			s.Station = wtsPtrString(si.WinStationName, 64)
		}
		s.Client = wtsString(si.SessionID, wtsClientName)
		if b, ok := wtsQuery(si.SessionID, wtsSessionInfo); ok {
			if w, ok := parseWTSInfo(b); ok {
				s.LogonTime, s.IdleSec = w.Logon, idleOf(w)
			}
		}
		out = append(out, s)
	}
	return tidySessions(out), true
}

// wtsPtrString reads a NUL-terminated string without reading past it.
func wtsPtrString(p *uint16, max int) string {
	var u []uint16
	for i := 0; i < max; i++ {
		c := *(*uint16)(unsafe.Add(unsafe.Pointer(p), i*2))
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return syscall.UTF16ToString(u)
}

// InteractiveSessionID returns the id of the first interactive session with a
// logged-on user (console or RDP), or 0 when nobody is logged on. Used to
// launch the remote support worker in the user's session (1.0.67).
func InteractiveSessionID() uint32 {
	ss, ok := Sessions()
	if !ok {
		return 0
	}
	for _, s := range ss {
		if s.User == "" {
			continue
		}
		switch s.State {
		case "active", "connected", "disconnected", "connectquery":
			return s.ID
		}
	}
	return 0
}
