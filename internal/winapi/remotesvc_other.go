//go:build !windows

package winapi

// RemoteRunOnce: Windows only.
func RemoteRunOnce(host, name, display, binPath string) error { return errUnsupported }

// RemoteServiceState: Windows only.
func RemoteServiceState(host, name string) (string, error) { return "", errUnsupported }
