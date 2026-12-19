//go:build windows

package winapi

import (
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	procRegisterClassExW         = user32.NewProc("RegisterClassExW")
	procCreateWindowExW          = user32.NewProc("CreateWindowExW")
	procDefWindowProcW           = user32.NewProc("DefWindowProcW")
	procDestroyWindow            = user32.NewProc("DestroyWindow")
	procGetMessageW              = user32.NewProc("GetMessageW")
	procTranslateMessage         = user32.NewProc("TranslateMessage")
	procDispatchMessageW         = user32.NewProc("DispatchMessageW")
	procPostQuitMessage          = user32.NewProc("PostQuitMessage")
	procPostMessageW             = user32.NewProc("PostMessageW")
	procRegisterWindowMessageW   = user32.NewProc("RegisterWindowMessageW")
	procCreatePopupMenu          = user32.NewProc("CreatePopupMenu")
	procAppendMenuW              = user32.NewProc("AppendMenuW")
	procTrackPopupMenu           = user32.NewProc("TrackPopupMenu")
	procDestroyMenu              = user32.NewProc("DestroyMenu")
	procSetMenuDefaultItem       = user32.NewProc("SetMenuDefaultItem")
	procGetCursorPos             = user32.NewProc("GetCursorPos")
	procSetForegroundWindow      = user32.NewProc("SetForegroundWindow")
	procCreateIconFromResourceEx = user32.NewProc("CreateIconFromResourceEx")
	procGetSystemMetrics         = user32.NewProc("GetSystemMetrics")
	procDestroyIcon              = user32.NewProc("DestroyIcon")
	procShellNotifyIconW         = shell32.NewProc("Shell_NotifyIconW")
)

const (
	wmNull              = 0x0000
	wmDestroy           = 0x0002
	wmClose             = 0x0010
	wmQueryEndSession   = 0x0011
	wmEndSession        = 0x0016
	wmLButtonUp         = 0x0202
	wmLButtonDblClk     = 0x0203
	wmRButtonUp         = 0x0205
	wmUser              = 0x0400
	wmTray              = wmUser + 1
	wmApplyUpdate       = wmUser + 2
	ninBalloonUserClick = wmUser + 5

	nimAdd    = 0
	nimModify = 1
	nimDelete = 2

	nifMessage = 0x01
	nifIcon    = 0x02
	nifTip     = 0x04
	nifInfo    = 0x10

	mfString    = 0x0000
	mfGrayed    = 0x0001
	mfChecked   = 0x0008
	mfSeparator = 0x0800

	tpmRightButton = 0x0002
	tpmReturnCmd   = 0x0100
	tpmNoNotify    = 0x0080
)

// Notification icon kinds.
const (
	NotifyInfo    = 1
	NotifyWarning = 2
	NotifyError   = 3
)

type guid struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

type notifyIconData struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         guid
	HBalloonIcon     uintptr
}

type wndClassEx struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     uintptr
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

type point struct{ X, Y int32 }

type msg struct {
	HWnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
	Private uint32
}

// MenuItem describes an entry of the tray context menu.
type MenuItem struct {
	ID        int
	Title     string
	Checked   bool
	Disabled  bool
	Default   bool
	Separator bool
}

// Tray is a notification-area icon with a context menu and balloon
// notifications (shown as toasts on Windows 10/11).
type Tray struct {
	mu           sync.Mutex
	hwnd         uintptr
	icon         uintptr
	tip          string
	taskbarMsg   uint32
	ready        chan struct{}
	lastOpen     time.Time // не открывать панель на каждую часть двойного клика
	OnOpen       func()
	OnMenu       func(id int)
	OnExit       func()
	MenuProvider func() []MenuItem
}

var trayInstance *Tray

// NewTray creates the tray icon and starts its message loop on a dedicated
// OS thread. ico must contain an icon image in ICO/DIB format.
func NewTray(tip string, ico []byte) *Tray {
	t := &Tray{tip: tip, ready: make(chan struct{})}
	trayInstance = t
	t.icon = iconFromICO(ico)
	go t.loop()
	<-t.ready
	return t
}

func (t *Tray) loop() {
	runtime.LockOSThread()
	hinst, _, _ := procGetModuleHandleW.Call(0)
	className := u16("Zentrix CSLTrayWindow")
	wc := wndClassEx{
		LpfnWndProc:   syscall.NewCallback(trayWndProc),
		HInstance:     hinst,
		LpszClassName: className,
	}
	wc.CbSize = uint32(unsafe.Sizeof(wc))
	procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	hwnd, _, _ := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(className)), uintptr(unsafe.Pointer(u16("Zentrix CSL"))),
		0, 0, 0, 0, 0, 0, 0, hinst, 0)
	tm, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(u16("TaskbarCreated"))))
	t.mu.Lock()
	t.hwnd = hwnd
	t.taskbarMsg = uint32(tm)
	t.mu.Unlock()
	t.add()
	close(t.ready)

	var m msg
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func trayWndProc(hwnd, message, wparam, lparam uintptr) uintptr {
	t := trayInstance
	switch uint32(message) {
	case wmTray:
		switch uint32(lparam & 0xffff) {
		case wmLButtonUp, wmLButtonDblClk, ninBalloonUserClick:
			// одно нажатие открывает панель; UP+DBLCLK+UP двойного клика
			// гасятся паузой — окно одно
			if time.Since(t.lastOpen) < 700*time.Millisecond {
				return 0
			}
			t.lastOpen = time.Now()
			if t.OnOpen != nil {
				go t.OnOpen()
			}
		case wmRButtonUp:
			t.showMenu()
		}
		return 0
	case wmQueryEndSession:
		return 1
	case wmEndSession:
		if wparam != 0 && t.OnExit != nil {
			t.OnExit()
		}
		return 0
	case wmClose:
		// Sent by the installer (Restart Manager) - shut down gracefully.
		if t.OnExit != nil {
			go t.OnExit()
		}
		return 0
	case wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}
	if t != nil && t.taskbarMsg != 0 && uint32(message) == t.taskbarMsg {
		t.add() // explorer.exe restarted
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, message, wparam, lparam)
	return r
}

func (t *Tray) baseData() notifyIconData {
	var nid notifyIconData
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.HWnd = t.hwnd
	nid.UID = 1
	return nid
}

func copyU16(dst []uint16, s string) {
	u, _ := syscall.UTF16FromString(s)
	if len(u) > len(dst) {
		u = u[:len(dst)]
		u[len(u)-1] = 0
	}
	copy(dst, u)
}

func (t *Tray) add() {
	t.mu.Lock()
	defer t.mu.Unlock()
	nid := t.baseData()
	nid.UFlags = nifMessage | nifIcon | nifTip
	nid.UCallbackMessage = wmTray
	nid.HIcon = t.icon
	copyU16(nid.SzTip[:], t.tip)
	procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
}

// SetIcon changes the tray icon.
func (t *Tray) SetIcon(ico []byte) {
	h := iconFromICO(ico)
	if h == 0 {
		return
	}
	t.mu.Lock()
	old := t.icon
	t.icon = h
	nid := t.baseData()
	nid.UFlags = nifIcon
	nid.HIcon = h
	procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
	t.mu.Unlock()
	if old != 0 {
		procDestroyIcon.Call(old)
	}
}

// SetTip changes the tooltip text (max 127 chars).
func (t *Tray) SetTip(tip string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.tip = tip
	nid := t.baseData()
	nid.UFlags = nifTip
	copyU16(nid.SzTip[:], tip)
	procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

// Notify shows a balloon / toast notification.
func (t *Tray) Notify(title, text string, kind int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	nid := t.baseData()
	nid.UFlags = nifInfo
	copyU16(nid.SzInfoTitle[:], title)
	copyU16(nid.SzInfo[:], text)
	nid.DwInfoFlags = uint32(kind) | 0x10 // NIIF_NOSOUND: we play our own alarm
	procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

// Remove deletes the tray icon.
func (t *Tray) Remove() {
	t.mu.Lock()
	defer t.mu.Unlock()
	nid := t.baseData()
	procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
}

func (t *Tray) showMenu() {
	if t.MenuProvider == nil {
		return
	}
	items := t.MenuProvider()
	menu, _, _ := procCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	defer procDestroyMenu.Call(menu)
	for _, it := range items {
		if it.Separator {
			procAppendMenuW.Call(menu, mfSeparator, 0, 0)
			continue
		}
		flags := uintptr(mfString)
		if it.Checked {
			flags |= mfChecked
		}
		if it.Disabled {
			flags |= mfGrayed
		}
		procAppendMenuW.Call(menu, flags, uintptr(it.ID), uintptr(unsafe.Pointer(u16(it.Title))))
		if it.Default {
			procSetMenuDefaultItem.Call(menu, uintptr(it.ID), 0)
		}
	}
	var p point
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&p)))
	procSetForegroundWindow.Call(t.hwnd)
	cmd, _, _ := procTrackPopupMenu.Call(menu, tpmRightButton|tpmReturnCmd|tpmNoNotify, uintptr(p.X), uintptr(p.Y), 0, t.hwnd, 0)
	procPostMessageW.Call(t.hwnd, wmNull, 0, 0)
	if cmd != 0 && t.OnMenu != nil {
		go t.OnMenu(int(cmd))
	}
}

// iconFromICO creates an HICON from the ICO image that best matches the
// system small-icon size (16 px at 100% DPI, 20 at 125%, 24 at 150%, ...).
func iconFromICO(ico []byte) uintptr {
	if len(ico) < 22 {
		return 0
	}
	want := 16
	if m, _, _ := procGetSystemMetrics.Call(49); m > 0 { // SM_CXSMICON
		want = int(m)
	}
	n := int(ico[4]) | int(ico[5])<<8
	best, bestDim := -1, 0
	for i := 0; i < n && 6+16*i+16 <= len(ico); i++ {
		dim := int(ico[6+16*i])
		if dim == 0 {
			dim = 256
		}
		// smallest image >= wanted size, otherwise the largest one
		if best < 0 || (dim >= want && (bestDim < want || dim < bestDim)) || (bestDim < want && dim > bestDim) {
			best, bestDim = i, dim
		}
	}
	e := ico[6+16*best:]
	size := int(uint32(e[8]) | uint32(e[9])<<8 | uint32(e[10])<<16 | uint32(e[11])<<24)
	off := int(uint32(e[12]) | uint32(e[13])<<8 | uint32(e[14])<<16 | uint32(e[15])<<24)
	if off+size > len(ico) || size == 0 {
		return 0
	}
	data := ico[off : off+size]
	r, _, _ := procCreateIconFromResourceEx.Call(uintptr(unsafe.Pointer(&data[0])), uintptr(size), 1, 0x00030000, uintptr(want), uintptr(want), 0)
	return r
}
