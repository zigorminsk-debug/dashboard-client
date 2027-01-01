//go:build !windows

package winapi

// ShareEnum: только Windows.
func ShareEnum(host string) ([]Share, error) { return nil, errUnsupported }
