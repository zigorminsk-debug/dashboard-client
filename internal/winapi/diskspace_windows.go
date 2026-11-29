//go:build windows

package winapi

import (
	"syscall"
	"unsafe"
)

// DiskSpace returns the free (available to the caller) and total bytes of
// the volume holding path; network shares (\\server\share\dir) work too.
func DiskSpace(path string) (free, total uint64, err error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, 0, err
	}
	var avail, tot, all uint64
	r, _, e := procGetDiskFreeSpaceExW.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&avail)), uintptr(unsafe.Pointer(&tot)), uintptr(unsafe.Pointer(&all)))
	if r == 0 {
		return 0, 0, e
	}
	return avail, tot, nil
}
