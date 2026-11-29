//go:build !windows

package vpn

// sysAdapters: outside Windows adapters are classified by name only
// (wg0, tun0, zt…, tailscale0, ppp0).
func sysAdapters() map[int]sysInfo { return nil }
