//go:build !windows

package winapi

import "errors"

// Remote input injection: only Windows has a real implementation
// (input_windows.go). On other platforms these return an error so the remote
// support session degrades to screen viewing + chat + terminal instead of
// taking control of the pointer and keyboard.

var errNoInput = errors.New("ввод с мыши и клавиатуры поддерживается только на Windows")

func InjectMouse(x, y, button int, down bool) error { return errNoInput }
func InjectMouseClick(x, y int) error               { return errNoInput }
func InjectMouseWheel(delta int) error              { return errNoInput }
func InjectKey(name string) error                   { return errNoInput }
func InjectText(s string) error                     { return errNoInput }
