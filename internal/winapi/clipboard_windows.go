//go:build windows

package winapi

// Clipboard (буфет обмена) for the remote support session: reading and
// writing the text clipboard. These run in the user-session worker (the
// service in session 0 has no clipboard).
//
// Note on unsafe: GlobalLock returns the block pointer as its RETURN value,
// and go vet's unsafeptr check rejects converting a uintptr variable that
// came from a Call result (unlike pointers filled through an out-param, as
// in wts_windows.go). So we never convert the block pointer at all: the
// length comes from lstrlenW and the bytes move via RtlMoveMemory, with the
// Go-side buffer passed as uintptr(unsafe.Pointer(&buf[0])) — the same
// vet-clean shape as shot_windows.go.

import (
	"encoding/binary"
	"errors"
	"syscall"
	"time"
	"unsafe"
)

var (
	procOpenClipboard    = &lazyProc{dll: "user32.dll", name: "OpenClipboard"}
	procCloseClipboard   = &lazyProc{dll: "user32.dll", name: "CloseClipboard"}
	procGetClipboardData = &lazyProc{dll: "user32.dll", name: "GetClipboardData"}
	procSetClipboardData = &lazyProc{dll: "user32.dll", name: "SetClipboardData"}
	procEmptyClipboard   = &lazyProc{dll: "user32.dll", name: "EmptyClipboard"}
	procGlobalAlloc      = &lazyProc{dll: "kernel32.dll", name: "GlobalAlloc"}
	procGlobalLock       = &lazyProc{dll: "kernel32.dll", name: "GlobalLock"}
	procGlobalUnlock     = &lazyProc{dll: "kernel32.dll", name: "GlobalUnlock"}
	procGlobalFree       = &lazyProc{dll: "kernel32.dll", name: "GlobalFree"}
	procLstrlenW         = &lazyProc{dll: "kernel32.dll", name: "lstrlenW"}
	procRtlMoveMemory    = &lazyProc{dll: "kernel32.dll", name: "RtlMoveMemory"}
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
	block, _, _ := procGlobalLock.Call(h)
	if block == 0 {
		return ""
	}
	defer procGlobalUnlock.Call(h)

	// clipboard text is NUL-terminated; lstrlenW measures it in characters
	// (it reads the locked block, so this is safe), then RtlMoveMemory copies
	// the bytes into Go memory. The block pointer stays a uintptr end to
	// end — nothing converts it (see the file comment).
	n, _, _ := procLstrlenW.Call(block)
	if n == 0 {
		return ""
	}
	size := uintptr(n+1) * 2 // characters + trailing NUL, in bytes
	b := make([]byte, size)
	procRtlMoveMemory.Call(
		uintptr(unsafe.Pointer(&b[0])),
		block,
		size,
	)
	u := make([]uint16, size/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	return syscall.UTF16ToString(u)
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
	size := uintptr(len(u)) * 2 // include trailing NUL
	h, _, _ := procGlobalAlloc.Call(ghMemMoveable, size)
	if h == 0 {
		return errors.New("GlobalAlloc failed")
	}
	block, _, _ := procGlobalLock.Call(h)
	if block == 0 {
		procGlobalFree.Call(h)
		return errors.New("GlobalLock failed")
	}
	// copy the UTF-16 bytes (including the NUL) into the locked block; the
	// block pointer stays a uintptr — nothing converts it (see file comment)
	b := make([]byte, size)
	for i := 0; i < len(u); i++ {
		binary.LittleEndian.PutUint16(b[i*2:], u[i])
	}
	procRtlMoveMemory.Call(
		block,
		uintptr(unsafe.Pointer(&b[0])),
		size,
	)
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
