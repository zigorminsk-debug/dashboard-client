//go:build windows

package winapi

import (
	"errors"
	"unicode/utf16"
	"unsafe"
)

// WTSSendMessage: a message box in the session of a logged-on user — the
// classic «msg.exe» mechanism. The Zentrix CSL Agent service (session 0) shows
// the text in every interactive session; nothing is executed, only displayed.
var procWTSSendMessageW = wtsapi32.NewProc("WTSSendMessageW")

const (
	// MessageBox styles of the message dialog: one OK button, warning icon,
	// on top of other windows (a service draws nothing itself, so without
	// TOPMOST/SETFOREGROUND the box may hide behind the user's windows).
	mbIconWarning   = 0x00000030
	mbSystemModal   = 0x00001000
	mbSetForeground = 0x00010000
	mbTopmost       = 0x00040000
	sendMsgStyle    = mbIconWarning | mbSystemModal | mbSetForeground | mbTopmost

	// The consent question (AskMessage, 1.0.73): Yes/No buttons.
	mbYesNo     = 0x00000004
	askMsgStyle = sendMsgStyle | mbYesNo

	sendMsgMaxWchars = 1024 // the box reads only this much of the text

	// MessageBox responses of WTSSendMessageW (bWait = TRUE).
	idYes   = 6
	idNo    = 7
	idClose = 8
)

// SendMessage shows a message box in the user session sessionID. timeoutSec
// closes the box automatically (0 — stays until OK is clicked). An error is
// returned when the box could not be shown (no interactive session, access
// denied).
func SendMessage(sessionID uint32, title, text string, timeoutSec int) error {
	if wtsapi32.Load() != nil {
		return errors.New("wtsapi32.dll недоступна")
	}
	t := sendMsgString(title)
	m := sendMsgString(text)
	var resp uint32
	r, _, callErr := procWTSSendMessageW.Call(0, uintptr(sessionID), // 0 = WTS_CURRENT_SERVER_HANDLE
		uintptr(unsafe.Pointer(&t[0])), uintptr(len(t)*2),
		uintptr(unsafe.Pointer(&m[0])), uintptr(len(m)*2),
		uintptr(sendMsgStyle), uintptr(timeout(timeoutSec)),
		uintptr(unsafe.Pointer(&resp)), 0) // bWait = FALSE: do not block the service
	if r == 0 {
		return errors.New("не удалось показать сообщение" + sendMsgErr(callErr))
	}
	return nil
}

// AskMessage shows a Yes/No box in the session of a logged-on user and waits
// for the answer (the consent question of remote control, 1.0.73). yes is
// true ONLY on an explicit «Да»; «Нет», closing the box or the timeout give
// yes=false with answered=true or answered=false (timeout). The call blocks
// until the user answers or the timeout expires — run it in a goroutine.
func AskMessage(sessionID uint32, title, text string, timeoutSec int) (yes, answered bool, err error) {
	if wtsapi32.Load() != nil {
		return false, false, errors.New("wtsapi32.dll недоступна")
	}
	t := sendMsgString(title)
	m := sendMsgString(text)
	var resp uint32
	r, _, callErr := procWTSSendMessageW.Call(0, uintptr(sessionID), // 0 = WTS_CURRENT_SERVER_HANDLE
		uintptr(unsafe.Pointer(&t[0])), uintptr(len(t)*2),
		uintptr(unsafe.Pointer(&m[0])), uintptr(len(m)*2),
		uintptr(askMsgStyle), uintptr(timeout(timeoutSec)),
		uintptr(unsafe.Pointer(&resp)), 1) // bWait = TRUE: wait for the answer
	if r == 0 {
		return false, false, errors.New("не удалось показать сообщение" + sendMsgErr(callErr))
	}
	switch resp {
	case idYes:
		return true, true, nil
	case idNo, idClose:
		return false, true, nil
	}
	// timeout: the box closed itself without an answer
	return false, false, nil
}

// sendMsgString encodes a string for WTSSendMessageW: UTF-16, NUL-terminated,
// bounded by the API.
func sendMsgString(s string) []uint16 {
	r := []rune(s)
	if len(r) > sendMsgMaxWchars {
		r = r[:sendMsgMaxWchars]
	}
	u := utf16.Encode(r)
	return append(u, 0)
}

// timeout keeps the value in the DWORD range.
func timeout(sec int) int {
	if sec < 0 {
		return 0
	}
	if sec > 86400 {
		return 86400
	}
	return sec
}

// sendMsgErr appends the Windows error text, if there is one worth showing.
func sendMsgErr(err error) string {
	const ok = "The operation completed successfully."
	if err == nil || err.Error() == ok {
		return ""
	}
	return ": " + err.Error()
}
