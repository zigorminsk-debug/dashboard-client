//go:build !windows

package winapi

// PowerStatus is not available outside Windows.
func PowerStatus() (Power, bool) { return Power{}, false }
