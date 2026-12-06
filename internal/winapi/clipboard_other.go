//go:build !windows

package winapi

import "errors"

// Clipboard is not available outside Windows.
var errClipboard = errors.New("буфет обмена недоступен")

// GetClipboardText returns "" — no clipboard outside Windows.
func GetClipboardText() string { return "" }

// SetClipboardText returns an error — no clipboard outside Windows.
func SetClipboardText(text string) error { return errClipboard }
