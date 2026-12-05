//go:build windows

package agent

// Запускач «позвать администратора» на Windows: снимок экрана делает
// winapi.CaptureScreen (внутренний/winapi/shot_windows.go).

import (
	"image"

	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

func captureScreen() (*image.RGBA, error) { return winapi.CaptureScreen() }
