//go:build windows

package winapi

// Remote input injection for the «help me please» remote support session
// (1.0.67, agent/help_windows.go). The administrator's mouse and keyboard
// events arrive over the pinned report channel (report.HelpReply.Inputs) and
// are injected here with SendInput — the same session that CaptureScreen
// reads the screen from, so the actions land on the user's interactive
// desktop. No third-party software or extra ports: the events travel over the
// agent's existing report connection to NetMonitor.

import (
	"errors"
	"unicode/utf16"
	"syscall"
	"unsafe"
)

var (
	procSendInput        = user32.NewProc("SendInput")
	procGetSystemMetrics = user32.NewProc("GetSystemMetrics")
	procVkKeyScanW       = user32.NewProc("VkKeyScanW")
)

const (
	inputMouse    = 0
	inputKeyboard = 1

	mouseFMove       = 0x0001
	mouseFLeftDown   = 0x0002
	mouseFLeftUp     = 0x0004
	mouseFRightDown  = 0x0008
	mouseFRightUp    = 0x0010
	mouseFMiddleDown = 0x0020
	mouseFMiddleUp   = 0x0040
	mouseFWheel      = 0x0800
	mouseFAbsolute   = 0x8000

	keyFPress   = 0x0000
	keyFRelease = 0x0002

	vkShift = 0x10
)

// mouseInput mirrors Windows MOUSEINPUT; keyInput mirrors KEYBDINPUT.
type mouseInput struct {
	Dx        int32
	Dy        int32
	MouseData uint32
	Flags     uint32
	Time      uint32
	Extra     uintptr
}

type keyInput struct {
	Vk    uint16
	Scan  uint16
	Flags uint32
	Time  uint32
	Extra uintptr
}

// input mirrors Windows INPUT. The union is declared as mouseInput (the
// largest member, 8-byte aligned, 32 bytes) so the layout matches the C
// struct on x64: type at 0, union at 8, size 40. keyInput is overlaid into
// the same space with an unsafe cast in keyEv.
type input struct {
	Type  uint32
	_     uint32 // padding: the union must be 8-byte aligned
	Union mouseInput
}

// mouseEv builds a mouse INPUT; keyEv builds a keyboard INPUT.
func mouseEv(mi mouseInput) input {
	return input{Type: inputMouse, Union: mi}
}

func keyEv(ki keyInput) input {
	var in input
	in.Type = inputKeyboard
	*(*keyInput)(unsafe.Pointer(&in.Union)) = ki // overlay into the union space
	return in
}

func sendInput(events []input) error {
	if len(events) == 0 {
		return nil
	}
	r, _, callErr := procSendInput.Call(
		uintptr(len(events)),
		uintptr(unsafe.Pointer(&events[0])),
		uintptr(unsafe.Sizeof(input{})),
	)
	if r != uintptr(len(events)) {
		return errors.New("SendInput не ввёл все события")
	}
	if callErr != syscall.Errno(0) {
		return errors.New("SendInput: " + callErr.Error())
	}
	return nil
}

// screenSize returns the virtual screen width and height (all monitors).
func screenSize() (int, int) {
	w, _, _ := procGetSystemMetrics.Call(0) // SM_CXSCREEN
	h, _, _ := procGetSystemMetrics.Call(1) // SM_CYSCREEN
	return int(w), int(h)
}

// absXY maps screen coordinates to the 0..65535 range SendInput expects with
// MOUSEEVENTF_ABSOLUTE.
func absXY(x, y int) (int32, int32) {
	cx, cy := screenSize()
	if cx <= 1 {
		cx = 1
	}
	if cy <= 1 {
		cy = 1
	}
	if x < 0 {
		x = 0
	}
	if y < 0 {
		y = 0
	}
	if x >= cx {
		x = cx - 1
	}
	if y >= cy {
		y = cy - 1
	}
	return int32(x * 65535 / (cx - 1)), int32(y * 65535 / (cy - 1))
}

// InjectMouse moves the pointer to (x,y) in absolute screen coordinates and
// optionally presses/releases a button. button: 0 left, 1 right, 2 middle.
func InjectMouse(x, y, button int, down bool) error {
	dx, dy := absXY(x, y)
	events := []input{mouseEv(mouseInput{Dx: dx, Dy: dy, Flags: mouseFMove | mouseFAbsolute})}
	var flag uint32
	if down {
		switch button {
		case 1:
			flag = mouseFRightDown
		case 2:
			flag = mouseFMiddleDown
		default:
			flag = mouseFLeftDown
		}
	} else {
		switch button {
		case 1:
			flag = mouseFRightUp
		case 2:
			flag = mouseFMiddleUp
		default:
			flag = mouseFLeftUp
		}
	}
	events = append(events, mouseEv(mouseInput{Flags: flag}))
	return sendInput(events)
}

// InjectMouseClick performs a full left click at (x,y): move, down, up.
func InjectMouseClick(x, y int) error {
	dx, dy := absXY(x, y)
	return sendInput([]input{
		mouseEv(mouseInput{Dx: dx, Dy: dy, Flags: mouseFMove | mouseFAbsolute}),
		mouseEv(mouseInput{Flags: mouseFLeftDown}),
		mouseEv(mouseInput{Flags: mouseFLeftUp}),
	})
}

// InjectMouseWheel scrolls the wheel by delta (positive = down/away).
func InjectMouseWheel(delta int) error {
	if delta == 0 {
		return nil
	}
	return sendInput([]input{mouseEv(mouseInput{MouseData: uint32(int16(delta)), Flags: mouseFWheel})})
}

// InjectKey presses and releases a named virtual key (see keyVK).
func InjectKey(name string) error {
	vk, err := keyVK(name)
	if err != nil {
		return err
	}
	return sendInput([]input{
		keyEv(keyInput{Vk: vk, Flags: keyFPress}),
		keyEv(keyInput{Vk: vk, Flags: keyFRelease}),
	})
}

// InjectText types a string, character by character, using VkKeyScan so any
// key on the current layout works (including shift for uppercase and symbols).
func InjectText(s string) error {
	for _, r := range s {
		if err := injectRune(r); err != nil {
			return err
		}
	}
	return nil
}

// keyVK resolves a key name or a single character to a virtual-key code.
func keyVK(name string) (uint16, error) {
	if name == "" {
		return 0, errors.New("пустое имя клавиши")
	}
	if n := len(name); n == 1 {
		if vk, _, ok := vkKeyScanRune(rune(name[0])); ok {
			return vk, nil
		}
	}
	switch name {
	case "enter", "return":
		return 0x0D, nil
	case "esc", "escape":
		return 0x1B, nil
	case "tab":
		return 0x09, nil
	case "space":
		return 0x20, nil
	case "backspace":
		return 0x08, nil
	case "delete", "del":
		return 0x2E, nil
	case "insert", "ins":
		return 0x2D, nil
	case "home":
		return 0x24, nil
	case "end":
		return 0x23, nil
	case "pageup":
		return 0x21, nil
	case "pagedown":
		return 0x22, nil
	case "up":
		return 0x26, nil
	case "down":
		return 0x28, nil
	case "left":
		return 0x25, nil
	case "right":
		return 0x27, nil
	case "ctrl", "control":
		return 0x11, nil
	case "alt", "menu":
		return 0x12, nil
	case "shift":
		return vkShift, nil
	case "win":
		return 0x5B, nil
	}
	if len(name) == 2 && name[0] == 'f' && name[1] >= '1' && name[1] <= '9' {
		return uint16(0x70 + (name[1] - '1')), nil
	}
	return 0, errors.New("неизвестная клавиша: " + name)
}

func injectRune(r rune) error {
	vk, shift, ok := vkKeyScanRune(r)
	if !ok {
		return nil // the current keyboard layout has no key for this character
	}
	var events []input
	if shift&1 != 0 { // need Shift held
		events = append(events, keyEv(keyInput{Vk: vkShift, Flags: keyFPress}))
	}
	events = append(events,
		keyEv(keyInput{Vk: vk, Flags: keyFPress}),
		keyEv(keyInput{Vk: vk, Flags: keyFRelease}),
	)
	if shift&1 != 0 {
		events = append(events, keyEv(keyInput{Vk: vkShift, Flags: keyFRelease}))
	}
	return sendInput(events)
}

// vkKeyScanRune maps a rune to a virtual-key code and the modifier bits
// VkKeyScanW reports (1 = Shift). Returns ok=false when the layout has no key.
func vkKeyScanRune(r rune) (uint16, uint32, bool) {
	w16, _ := utf16.EncodeRune(r)
	if w16 == 0xFFFF {
		return 0, 0, false
	}
	var vk, shift uint16
	r1, _, _ := procVkKeyScanW.Call(
		uintptr(w16),
		uintptr(unsafe.Pointer(&vk)),
		uintptr(unsafe.Pointer(&shift)),
	)
	if r1 == 0xFFFF {
		return 0, 0, false
	}
	return vk, uint32(shift), true
}
