//go:build !windows

package agent

import (
	"errors"
	"image"
)

// На других системах снимок экрана не делается: заявка уходит без снимка.
func captureScreen() (*image.RGBA, error) {
	return nil, errors.New("снимок экрана делается только в Windows")
}
