//go:build windows

package winapi

import (
	"syscall"
	"unsafe"
)

var procGetIpNetTable = iphlpapi.NewProc("GetIpNetTable")

// ArpTable returns the IPv4 ARP cache (GetIpNetTable).
func ArpTable() ([]ArpEntry, error) {
	var size uint32
	procGetIpNetTable.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if size == 0 {
		return nil, nil
	}
	size += 24 * 16 // the table may grow between the two calls
	buf := make([]byte, size)
	r, _, _ := procGetIpNetTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 1)
	if r != 0 {
		return nil, syscall.Errno(r)
	}
	return parseIPNetTable(buf), nil
}
