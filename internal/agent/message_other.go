//go:build !windows

package agent

import "fmt"

// Сообщение пользователям — только Windows (см. message_windows.go).
func messageToUsers(arg string) (string, error) {
	return "", fmt.Errorf("сообщение пользователям работает только на Windows")
}
