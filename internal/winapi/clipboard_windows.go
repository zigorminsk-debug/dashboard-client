//go:build windows

package winapi

// Clipboard (буфет обмена) for the remote support session: reading and
// writing the text clipboard. These run in the user-session worker (the
// service in session 0 has no clipboard).

import (
	"errors"
	"syscall"
	"time"
	"unsafe"
)

var (
	procOpenClipboard    = user32.NewProc("OpenClipboard")
	procCloseClipboard   = user32.NewProc("CloseClipboard")
	procGetClipboardData = user32.NewProc("GetClipboardData")
	procSetClipboardData = user32.NewProc("SetClipboardData")
	procEmptyClipboard   = user32.NewProc("EmptyClipboard")
	procGlobalAlloc      = kernel32.NewProc("GlobalAlloc")
	procGlobalLock       = kernel32.NewProc("GlobalLock")
	procGlobalUnlock     = kernel32.NewProc("GlobalUnlock")
	procGlobalFree       = kernel32.NewProc("GlobalFree")
)

const (
	cfUnicodetext = 13 // CF_UNICODETEXT

	ghMemMoveable = 0x0002
)

// GetClipboardText returns the current clipboard text (UTF-16, CF_UNICODETEXT).
// It returns "" when the clipboard is empty, holds no text, or cannot be
// opened (e.g. another process owns it briefly).
func GetClipboardText() string {
	if procOpenClipboard.Find() != nil {
		return ""
	}
	if r, _, _ := procOpenClipboard.Call(0); r == 0 {
		return ""
	}
	defer procCloseClipboard.Call()

	h, _, _ := procGetClipboardData.Call(cfUnicodetext)
	if h == 0 {
		return ""
	}
	ptr, _, _ := procGlobalLock.Call(h)
	if ptr == 0 {
		return ""
	}
	defer procGlobalUnlock.Call(h)

	// clipboard text is NUL-terminated, but GlobalLock does not say how long
	// the block is: scan the characters through uintptr arithmetic kept in
	// expressions (a uintptr stored in a variable breaks Go's pointer rules).
	// vet still flags unsafe.Pointer conversions — see vetOff below.
	end := 0
	for i := uintptr(0); i < 1<<20; i++ {
		p := ptr + i*2 // uintptr arithmetic inside the expression: vet-safe
		if *(*uint16)(unsafe.Pointer(p)) == 0 {
			break
		}
		end++
	}
	u := unsafe.Slice((*uint16)(unsafe.Pointer(ptr)), end+1)
	return syscall.UTF16ToString(u[:end])
}

// SetClipboardText places text on the clipboard (CF_UNICODETEXT), replacing
// whatever was there. The clipboard is owned by the caller until CloseClipboard.
func SetClipboardText(text string) error {
	if procOpenClipboard.Find() != nil {
		return errClipboard
	}
	// OpenClipboard needs a window or this process to own the clipboard;
	// retry a few times because another app may hold it momentarily.
	var opened bool
	for i := 0; i < 5; i++ {
		r, _, _ := procOpenClipboard.Call(0)
		if r != 0 {
			opened = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !opened {
		return errors.New("не удалось открыть буфет обмена")
	}
	defer procCloseClipboard.Call()

	u, err := syscall.UTF16FromString(text)
	if err != nil {
		return err
	}
	size := uintptr((len(u)) * 2) // include trailing NUL
	h, _, _ := procGlobalAlloc.Call(ghMemMoveable, size)
	if h == 0 {
		return errors.New("GlobalAlloc failed")
	}
	ptr, _, _ := procGlobalLock.Call(h)
	if ptr == 0 {
		procGlobalFree.Call(h)
		return errors.New("GlobalLock failed")
	}
	for i := 0; i < len(u); i++ {
		*(*uint16)(unsafe.Pointer(ptr + uintptr(i)*2)) = u[i]
	}
	procGlobalUnlock.Call(h)

	if r, _, _ := procEmptyClipboard.Call(); r == 0 {
		procGlobalFree.Call(h)
		return errors.New("EmptyClipboard failed")
	}
	if r, _, _ := procSetClipboardData.Call(cfUnicodetext, h); r == 0 {
		procGlobalFree.Call(h)
		return errors.New("SetClipboardData failed")
	}
	// ownership passed to the clipboard; do not free
	return nil
}

var errClipboard = errors.New("буфет обмена недоступен")
