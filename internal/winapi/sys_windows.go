//go:build windows

package winapi

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"
	"unsafe"
)

// ---------------------------------------------------------------- ICMP

// Ping sends one ICMP echo request to dst. When src is non-nil the request
// is sent from that local address (used to force traffic through the
// Radmin VPN adapter). No administrator rights are required.
func Ping(dst, src net.IP, timeout time.Duration) (time.Duration, error) {
	d4 := dst.To4()
	if d4 == nil {
		return 0, errors.New("поддерживаются только IPv4 адреса")
	}
	h, _, err := procIcmpCreateFile.Call()
	if h == 0 || h == ^uintptr(0) {
		return 0, fmt.Errorf("IcmpCreateFile: %v", err)
	}
	defer procIcmpCloseHandle.Call(h)

	var srcAddr uint32
	if s4 := src.To4(); s4 != nil {
		srcAddr = binary.LittleEndian.Uint32(s4)
	}
	dstAddr := binary.LittleEndian.Uint32(d4)
	payload := []byte("Zentrix CSL-ping-0123456789abcdef")
	reply := make([]byte, 256+len(payload))
	ms := uint32(timeout / time.Millisecond)
	if ms == 0 {
		ms = 1000
	}
	start := time.Now()
	n, _, callErr := procIcmpSendEcho2Ex.Call(h, 0, 0, 0,
		uintptr(srcAddr), uintptr(dstAddr),
		uintptr(unsafe.Pointer(&payload[0])), uintptr(len(payload)),
		0, uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), uintptr(ms))
	if n == 0 {
		if errno, ok := callErr.(syscall.Errno); ok {
			return 0, icmpError(uint32(errno))
		}
		return 0, errors.New("нет ответа")
	}
	status := binary.LittleEndian.Uint32(reply[4:8])
	rtt := binary.LittleEndian.Uint32(reply[8:12])
	if status != 0 {
		return 0, icmpError(status)
	}
	d := time.Duration(rtt) * time.Millisecond
	if d == 0 {
		d = time.Since(start)
		if d > time.Millisecond {
			d = time.Millisecond
		}
	}
	return d, nil
}

func icmpError(code uint32) error {
	switch code {
	case 11002:
		return errors.New("сеть назначения недоступна")
	case 11003:
		return errors.New("узел назначения недоступен")
	case 11010:
		return errors.New("превышен интервал ожидания")
	case 11013:
		return errors.New("TTL истёк при передаче")
	case 11050:
		return errors.New("общий сбой ICMP")
	case 1231:
		return errors.New("сеть недоступна")
	case 1232:
		return errors.New("узел недоступен")
	case 87:
		return errors.New("неверный параметр (адрес источника недоступен)")
	}
	return fmt.Errorf("ошибка ICMP %d", code)
}

// ---------------------------------------------------------------- metrics

type filetime struct{ lo, hi uint32 }

func (f filetime) u64() uint64 { return uint64(f.hi)<<32 | uint64(f.lo) }

// CPUTimes returns cumulative idle, kernel and user times (100ns units).
func CPUTimes() (idle, kernel, user uint64, err error) {
	var i, k, u filetime
	r, _, e := procGetSystemTimes.Call(uintptr(unsafe.Pointer(&i)), uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&u)))
	if r == 0 {
		return 0, 0, 0, e
	}
	return i.u64(), k.u64(), u.u64(), nil
}

type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

// Memory returns total and available physical memory in bytes.
func Memory() (total, avail uint64, err error) {
	var m memoryStatusEx
	m.Length = uint32(unsafe.Sizeof(m))
	r, _, e := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&m)))
	if r == 0 {
		return 0, 0, e
	}
	return m.TotalPhys, m.AvailPhys, nil
}

// Uptime returns the time since boot.
func Uptime() time.Duration {
	r, _, _ := procGetTickCount64.Call()
	return time.Duration(r) * time.Millisecond
}

// Volume describes a logical drive.
type Volume struct {
	Mount string
	Label string
	FS    string
	Total uint64
	Free  uint64
}

// FixedVolumes enumerates local fixed drives.
func FixedVolumes() []Volume {
	mask, _, _ := procGetLogicalDrives.Call()
	var out []Volume
	for i := 0; i < 26; i++ {
		if mask&(1<<uint(i)) == 0 {
			continue
		}
		root := string(rune('A'+i)) + `:\`
		t, _, _ := procGetDriveTypeW.Call(uintptr(unsafe.Pointer(u16(root))))
		if t != 3 { // DRIVE_FIXED
			continue
		}
		var freeAvail, total, totalFree uint64
		r, _, _ := procGetDiskFreeSpaceExW.Call(uintptr(unsafe.Pointer(u16(root))),
			uintptr(unsafe.Pointer(&freeAvail)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&totalFree)))
		if r == 0 || total == 0 {
			continue
		}
		label := make([]uint16, 261)
		fs := make([]uint16, 261)
		procGetVolumeInformationW.Call(uintptr(unsafe.Pointer(u16(root))), uintptr(unsafe.Pointer(&label[0])), 261, 0, 0, 0,
			uintptr(unsafe.Pointer(&fs[0])), 261)
		out = append(out, Volume{Mount: root[:2], Label: syscall.UTF16ToString(label), FS: syscall.UTF16ToString(fs), Total: total, Free: totalFree})
	}
	return out
}
