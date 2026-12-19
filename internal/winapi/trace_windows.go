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

var procGetBestRoute = iphlpapi.NewProc("GetBestRoute")

// ipOptionInformation is IP_OPTION_INFORMATION (the layout matches both
// 32- and 64-bit Windows: the pointer is naturally aligned).
type ipOptionInformation struct {
	TTL         uint8
	TOS         uint8
	Flags       uint8
	OptionsSize uint8
	OptionsData uintptr
}

// PingTTL sends one ICMP echo request with the given TTL (one traceroute
// step). hop is the address that answered: an intermediate router when the
// TTL expired on the way (reached=false) or the destination (reached=true).
// A hop that does not answer returns hop == nil and an error.
func PingTTL(dst, src net.IP, ttl int, timeout time.Duration) (hop net.IP, rtt time.Duration, reached bool, err error) {
	d4 := dst.To4()
	if d4 == nil {
		return nil, 0, false, errors.New("поддерживаются только IPv4 адреса")
	}
	h, _, e := procIcmpCreateFile.Call()
	if h == 0 || h == ^uintptr(0) {
		return nil, 0, false, fmt.Errorf("IcmpCreateFile: %v", e)
	}
	defer procIcmpCloseHandle.Call(h)
	var srcAddr uint32
	if s4 := src.To4(); s4 != nil {
		srcAddr = binary.LittleEndian.Uint32(s4)
	}
	opt := ipOptionInformation{TTL: uint8(ttl)}
	payload := []byte("Zentrix CSL-trace-0123456789abcd")
	reply := make([]byte, 256+len(payload))
	ms := uint32(timeout / time.Millisecond)
	if ms == 0 {
		ms = 1000
	}
	start := time.Now()
	n, _, callErr := procIcmpSendEcho2Ex.Call(h, 0, 0, 0,
		uintptr(srcAddr), uintptr(binary.LittleEndian.Uint32(d4)),
		uintptr(unsafe.Pointer(&payload[0])), uintptr(len(payload)),
		uintptr(unsafe.Pointer(&opt)), uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), uintptr(ms))
	status := binary.LittleEndian.Uint32(reply[4:8])
	if n == 0 {
		// "TTL expired" is reported as a failed call, but the reply buffer
		// still holds the address of the router that answered
		if errno, ok := callErr.(syscall.Errno); ok && uint32(errno) >= 11000 {
			status = uint32(errno)
		} else if status == 0 {
			return nil, 0, false, errors.New("нет ответа")
		}
	}
	addr := net.IPv4(reply[0], reply[1], reply[2], reply[3])
	rtt = time.Duration(binary.LittleEndian.Uint32(reply[8:12])) * time.Millisecond
	if rtt == 0 {
		rtt = time.Since(start)
		if rtt > time.Millisecond {
			rtt = time.Millisecond
		}
	}
	switch status {
	case 0:
		return addr, rtt, true, nil
	case 11013, 11014: // TTL expired in transit / during reassembly
		if addr.Equal(net.IPv4zero) {
			return nil, 0, false, errors.New("нет ответа")
		}
		return addr, rtt, false, nil
	case 11002, 11003, 11004, 11005: // destination net/host/protocol/port unreachable
		if !addr.Equal(net.IPv4zero) {
			return addr, rtt, false, icmpError(status)
		}
	}
	return nil, 0, false, icmpError(status)
}

// DefaultGateway returns the gateway this computer uses to reach dst (the
// default route when dst is nil).
func DefaultGateway(dst net.IP) (net.IP, error) {
	d4 := dst.To4()
	if d4 == nil {
		d4 = net.IPv4(8, 8, 8, 8).To4()
	}
	var row [14]uint32 // MIB_IPFORWARDROW
	r, _, _ := procGetBestRoute.Call(uintptr(binary.LittleEndian.Uint32(d4)), 0, uintptr(unsafe.Pointer(&row[0])))
	if r != 0 {
		return nil, fmt.Errorf("GetBestRoute: код %d", r)
	}
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], row[3])
	gw := net.IPv4(b[0], b[1], b[2], b[3])
	if gw.Equal(net.IPv4zero) {
		return nil, errors.New("маршрут без шлюза (адрес в локальной сети)")
	}
	return gw, nil
}
