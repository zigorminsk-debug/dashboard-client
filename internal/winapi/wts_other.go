//go:build !windows

package winapi

// Sessions: the logged-on users — Windows only.
func Sessions() ([]Session, bool) { return nil, false }
