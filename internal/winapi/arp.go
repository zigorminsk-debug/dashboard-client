package winapi

import (
	"encoding/binary"
	"net"
)

// ArpEntry is a row of the IPv4 neighbour (ARP) table.
type ArpEntry struct {
	IP     net.IP
	MAC    net.HardwareAddr
	Static bool
}

// parseIPNetTable decodes MIB_IPNETTABLE: DWORD count, then MIB_IPNETROW
// {Index, PhysAddrLen uint32; PhysAddr [8]byte; Addr uint32 (network order); Type uint32}.
func parseIPNetTable(buf []byte) []ArpEntry {
	if len(buf) < 4 {
		return nil
	}
	n := int(binary.LittleEndian.Uint32(buf))
	var out []ArpEntry
	for i := 0; i < n; i++ {
		off := 4 + i*24
		if off+24 > len(buf) {
			break
		}
		row := buf[off : off+24]
		typ := binary.LittleEndian.Uint32(row[20:])
		if typ == 2 { // invalid
			continue
		}
		l := int(binary.LittleEndian.Uint32(row[4:]))
		if l > 8 {
			l = 8
		}
		mac := net.HardwareAddr(append([]byte(nil), row[8:8+l]...))
		ip := net.IPv4(row[16], row[17], row[18], row[19])
		out = append(out, ArpEntry{IP: ip, MAC: mac, Static: typ == 4})
	}
	return out
}
