//go:build !windows

package winapi

// SendMessage is only on Windows (see wtsmsg_windows.go).
func SendMessage(sessionID uint32, title, text string, timeoutSec int) error {
	return nil
}
