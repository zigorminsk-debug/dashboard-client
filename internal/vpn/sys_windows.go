package vpn

import (
	"syscall"
	"unsafe"
)

const mibIfTypePPP = 23 // dial-up and VPN connections (L2TP, PPTP, SSTP, IKEv2)

// sysAdapters reads driver descriptions ("WireGuard Tunnel", "TAP-Windows
// Adapter V9", "Kerio Virtual Network Adapter") which are not available
// from package net, keyed by interface index.
func sysAdapters() map[int]sysInfo {
	out := map[int]sysInfo{}
	size := uint32(16 * 1024)
	for i := 0; i < 3; i++ {
		buf := make([]byte, size)
		ai := (*syscall.IpAdapterInfo)(unsafe.Pointer(&buf[0]))
		err := syscall.GetAdaptersInfo(ai, &size)
		if err == syscall.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return out
		}
		for a := ai; a != nil; a = a.Next {
			out[int(a.Index)] = sysInfo{desc: cstr(a.Description[:]), ppp: a.Type == mibIfTypePPP}
		}
		return out
	}
	return out
}

func cstr(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
